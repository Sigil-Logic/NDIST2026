/-
The instance the traces run in: payloads and keys are lists of octets, and tags are symbolic, so
two MAC terms are equal exactly when their keys, blocks, lengths and payloads are (the corpus's
Dolev-Yao reading, traces/README.md "Symbolic values").  The theorems in F4Props.lean hold for
every such instance; this one only runs the model.
-/
import F4

namespace TraceInst
open F4

abbrev Pay := List UInt8
/-- A key: its octets, as a separate type so its zero is not the payload's. -/
structure Key where
  octets : List UInt8
deriving DecidableEq, Repr

/-- A tag: the empty tag, or the MAC of (key, block, length, payload) as an uninterpreted term. -/
inductive Sym where
  | zero
  | mac (k : Key) (b n : UInt16) (p : Pay)
deriving DecidableEq, Repr

instance : Zero Sym := ⟨Sym.zero⟩
instance : Zero Pay := ⟨[]⟩
/-- Cryptol's zero key is 32 zero octets. -/
instance : Zero Key := ⟨⟨List.replicate 32 0⟩⟩

def macS : Key → UInt16 → UInt16 → Pay → Sym := Sym.mac

abbrev Pkt := Packet Pay Sym
abbrev Res := Result Pay Key Sym

def bits (cs : List Bool) : String := String.join (cs.map fun c => if c then "1" else "0")

end TraceInst
