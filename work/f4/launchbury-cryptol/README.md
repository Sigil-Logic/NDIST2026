# F4 per-block integrity: a Cryptol specification

Role: specification, issue #22.  A Cryptol model of F4 (`pqt_integrity.h`) with properties traced
to F4's share of PQT-REQ-309, 311 and 401..404, proved in SAW with the MAC uninterpreted, so each
property holds for every MAC.  PQT-REQ-405 and 407 are covered in F4's share only, and 406 is not
modeled here (see "Traceability").  The six `integrity` traces in the corpus are judged against the
model.

## Files

| File | What it is |
|---|---|
| `F4Params.cry` | The model's parameters: `Payload`, abstract (only `==` and `zero`), and `mac` |
| `F4.cry` | The model: state, `init`, `wrap`, `unwrap`, `noteMalformed`, `wipe` (SL-CRY-D001..D013) |
| `F4Props.cry` | Properties SL-CRY-P001..P053, reachability checks SL-CRY-R001..R005, set-up check U001 |
| `proofs.saw` | Proves every property with `w4_unint_bitwuzla ["mac"]`; `sat` for each R check |
| `inst/` | The model at 65,464-octet payloads with a stand-in MAC (`Octets65464.cry`), for traces |
| `tools/traces2cry.py` | Turns the corpus's integrity traces into Cryptol and judges them (`--run`) |
| `traces/Traces.cry` | Generated; do not edit |
| `mutants.sh` | Fourteen mutants of the model (M101–M114), each run against the proofs, and all but M110 against the traces |
| `run.sh` | Runs everything; exits nonzero on any failure |

## Running

Needs Cryptol 3.6.0, SAW 1.6 and Bitwuzla on `PATH`, plus Python 3.

    ./run.sh            # typecheck, proofs at payloads of 1, 2, 16, 512 octets, then traces
    ./mutants.sh        # control run, then the mutants

## Abstraction

- **Packets, not octets.**  F4 sees decoded packets (decoding is F2's).  A packet is opcode, block,
  payload length, payload and tag.  Everything else in a packet is one opaque value that F4 passes
  on unchanged.
- **The payload is abstract.**  `Payload` is a type parameter with equality and `zero` only, so the
  model cannot read, slice or measure a payload; Cryptol rejects any definition that tries.
- **The MAC is uninterpreted in every proof.**  `mac k b n P` stands for MAC(k, be16(b) ‖ P[0..n)).
  `inst/Octets65464.cry` defines a stand-in (FNV-1a based, not a MAC) only so traces can run.
  SL-CRY-U001 checks the set-up: a statement true of the placeholder but not of every function
  must fail to prove.
- **Dolev-Yao facts are explicit hypotheses.**  A property that needs "a different message gives a
  different tag" states it as a hypothesis marked `// A-01` (ASSUMPTIONS.md A-01), and an R check
  shows the hypothesis can be met, so the property is not vacuous.

## Assumptions

| ID | Assumption | Source |
|---|---|---|
| SL-CRY-A001 | Tags of distinct (key, message) pairs are distinct: the corpus's symbolic reading of A-01 ("a MAC tag cannot be produced without the key"), under which terms are equal only when they normalize to the same term.  Used only as stated hypotheses, in P050 and P051 | ASSUMPTIONS.md A-01; traces/README.md, "Symbolic values" |
| SL-CRY-A002 | F2 delivers well-formed packets: the payload length matches the payload, at most 65,464 octets.  Fields not named for a packet's kind are zero, so a plain DATA or ACK carries no tag (P052's hypothesis) | F2's contract; 07-c-api §2 |
| SL-CRY-A003 | Kdata and Kack are independent: they are KDF outputs under different labels ("PQT-v1 data", "PQT-v1 ack"), and A-01 makes the KDF's outputs independent.  D-F4-3 says only that DATA and ACK use different keys | ASSUMPTIONS.md A-01; 06-design.md D-F3-3 |
| SL-CRY-A004 | The adversary may read, drop, alter and inject any datagram.  The model represents this by quantifying every property over all incoming packets, with no constraint on their fields | ASSUMPTIONS.md A-10 |
| SL-CRY-A005 | The driver calls `init` before any other call, with auth_failure_max equal to the build's PQT-PAR-07 (at most 8), and gives F4 only the bound peer's datagrams.  P030 and P031 prove the count against the value `init` is given, so PQT-REQ-404 holds only if the driver passes PQT-PAR-07; `init` refuses other values (SL-CRY-M002).  Properties start from a state `init` produced (or any state satisfying `inv`, which `init` establishes and every call keeps: P001, P003) | ASSUMPTIONS.md A-11 |
| (none) | A-02, fresh transfer nonces, is what stops tagged blocks from one transfer verifying in another.  The model has one transfer and its keys as given, so it neither needs nor checks A-02 | ASSUMPTIONS.md A-02 |

## Modeling decisions the sources leave open

| ID | Decision | Why | ICD question |
|---|---|---|---|
| SL-CRY-M001 | `init` refuses `auth_failure_max = 0` with E_INVALID_ARGUMENT, and the refused result holds no keys (07-c-api §4, PQT-REQ-311) | D-F4-2 aborts on "the failure that brings the count to auth_failure_max"; with 0 that never happens, so read literally F4 never aborts | Filed on [#22](https://github.com/Sigil-Logic/NDIST2026/issues/22#issuecomment-7537229104) (8 Dec 2026), awaiting an answer |
| SL-CRY-M002 | `init` refuses `auth_failure_max` above PQT-PAR-07 (8) with E_INVALID_ARGUMENT, like 0 (P002) | PQT-PAR-07 is a ceiling, and a request above a ceiling other than `blksize` is refused (04-product-line.md, "Binding").  Filed on [#22](https://github.com/Sigil-Logic/NDIST2026/issues/22#issuecomment-7537229104) as open (8 Dec 2026); the Binding rule settles it, as Santiago Cuellar's Map of Trust review showed (9 Dec 2026) | Trace PQT-TR-F4-003 sets 10, against the ICD: reported on #22 |

## Traceability

| Requirement / criterion | Properties | Traces |
|---|---|---|
| PQT-REQ-309 a plain DATA or ACK in an authenticated transfer is dropped as a forgery (F4's clause) | P023 | 003, 004 |
| PQT-REQ-401 ADATA tagged over block and payload; SC-401.1 | P010, P020, P022, P050 (P020's instance), P052 | 001, 002 |
| PQT-REQ-402 AACK tagged over block; SC-402.1 | P011, P021, P022, P051, P052 | 001, 002, 003 |
| PQT-REQ-403 failures silent (F4's share: no packet to F1, nothing but the count changes) | P023, P024.  "Nothing is sent, no timer changes" and SC-403.1 are the composition's, with F1 and the driver | 003, 004 |
| PQT-REQ-404 abort at auth_failure_max; SC-404.1 | P020, P021 (a bad tag is a failure), P023 (a plain DATA or ACK is one), P024 (a malformed datagram is one), P030, P031, P032.  The driver's CANCEL(2) and ERROR 2, and SC-404.2 (dallying), are the composition's | 004, 005 |
| PQT-REQ-405 only base-protocol events reach F1; the sequence is delivered intact | F4's share: P027 (nothing tagged is passed to F1), P052 and P053 (one packet survives wrap then unwrap, including between separate sender and receiver instances).  The sequence statement needs F1: #31 | — |
| PQT-REQ-406 constant-time verify | Not modeled: the provider's `mac_verify` obligation | — |
| PQT-REQ-407 an ADATA's payload excludes the tag, for every purpose including termination (SC-407.1) | Partly.  F4's share: P010 and P022 show `wrap` and `unwrap` keep the payload and its length unchanged and the tag in its own field, so the length F1 tests for the final block never includes the tag.  The octet-level criterion SC-407.1 (4 + 1428 + 32 octets at blksize 1428 is not final) is F2's and the composition's, witnessed only by `pq_endpoint` traces | 001, 002 |
| PQT-REQ-311 keys wiped | P040 (wipe; refused calls afterward change nothing), P002 (a refused `init` holds no keys); in the model only, the binary is #24's job.  SC-311.1's second half (a call wipes any secret it computes and does not keep) is vacuous for F4: its calls compute only tags, which are not secret | — |
| 07-c-api §8 F1 is given the plain packet, never the tagged one | P022 | 002 |
| PQT-REQ-401, 402 intent (PQT-TS-01): a DATA or ACK reaches F1 only if the peer's `wrap` produced it | Not stated here.  P020 and P021 show a packet passes exactly when its tag is the MAC over its fields; the general claim needs the attacker's knowledge (the tags seen on the wire) over a sequence of calls, which is #31's model | — |
| D-F4-1 other opcodes wrapped unchanged | P012 | 001 |
| D-F4-2 count kept across passes; others uncounted | P025, P026 | 004, 005 |
| D-F4-3 key separation | P051 | 003, 006 |
| Invariant and init | P001, P002, P003 | — |

## Proof results

SAW 1.6, Cryptol 3.6.0, Bitwuzla, macOS, 8 Dec 2026.  `run.sh` first typechecks the model with
`Payload` and `mac` abstract.  Then, at each payload size, U001 found its counterexample (so `mac`
was uninterpreted), all 23 properties proved, and all five R checks found a witness:

| Payload size (octets) | Whole proof script |
|---|---|
| 1, 2, 16 | 1–2 s |
| 512 | 3 s |

Earlier, before the payload was made abstract, the same script took 21 s at 4,096 octets and
203 s at 16,384; at 65,464 SAW stalled building terms (P024 took 15½ min, P032 had no answer
after 10 min).  Those sizes are not needed for the result: see "Why the payload size does not
matter".

## Trace results

The model at 65,464-octet payloads with the stand-in MAC, judged against the corpus:

| Trace | Expected | Judged |
|---|---|---|
| PQT-TR-F4-001..005 | accept | accepted: every step matches |
| PQT-TR-F4-006 | reject | rejected at step 1 (an AACK tagged under Kdata does not pass) |

PQT-TR-F4-003 sets `auth_failure_max` to 10, above the PQT-PAR-07 ceiling, which `init` refuses
(SL-CRY-M002).  The runner checks that refusal as the trace's first bit and runs the steps from
`init` at 8.  The trace has four failures, so 8 and 10 give the same steps.  The conflict between
the trace and the ICD is reported on #22.

For every trace, the stand-in gives distinct values to MAC terms with different keys or messages,
so no trace passes through a stand-in collision.  The 14 `pq_endpoint` traces (101–114) need an
F1 model and are not judged here.

## Why the payload size does not matter

The proofs run at small payloads; the protocol's payloads are up to 65,464 octets.  Two facts carry
the result from one to the other.

1. **The model cannot look inside a payload.**  In `F4.cry` and `F4Props.cry`, `Payload` is an
   abstract type with only `==` and `zero` (`F4Params.cry`).  Cryptol typechecks both files at that
   type (`run.sh` does this first), so no definition reads, slices or measures a payload.  A model
   that did, for example testing `p.payload @ 0`, is rejected: "Inferred type is not sufficiently
   polymorphic".  The payload length `plen` is a separate 16-bit field, and nothing relates it to
   the payload's size.
2. **Small-model property of equality with uninterpreted functions.**  Each property is a
   universally quantified formula in which payloads occur only as arguments to `==` and to the
   uninterpreted `mac`.  A counterexample to such a formula depends only on which of its payload
   terms are equal (and on `mac`, which is arbitrary), so a counterexample in any domain gives one in
   every domain with at least as many elements as the formula has payload terms.  Hence, if a
   property holds over one such domain, it holds over all of them.  No property has more than three:
   `p.payload`, `P'` and `zero` (P050, R004), and `p.payload`, `P` and `zero` (P051, R005).  So the proof domain needs at least three values:
   below that floor a counterexample needing three distinct payloads cannot exist, and a false
   property could prove (one bit, two values, would be too small; two bits would do).  The smallest
   size proved here is one octet, 256 values, so it covers every larger size, 65,464 octets
   included.  The runs at 2, 16 and 512 octets agree, as they must.

How sure: fact 1 is checked by the typechecker.  Fact 2 is a standard result argued on paper here,
not checked by a tool.  Confidence in the argument as stated: high (about 90%), with the residual
risk in the count of payload terms per property, which the next maintainer should recheck when
adding a property.

**Checked in Lean for nine properties.**  `../launchbury-lean/` restates `F4.cry` in Lean, generic
in the payload type, and proves P010, P011, P020-P022 and P050-P053 for every payload type, so for
those the size step is a proof, not an argument.  The Lean model is a hand transcription; it gives
the same step-by-step results on the six traces, and the mutants are ported (its README).  The
other fourteen properties still rest on the argument above.

## Solver and SAW notes

- **Bitwuzla throughout.**  Over the octet model at full size, Z3, Yices and cvc5 gave no answer on
  P052 within 60 s (Z3 none in 10 min); Bitwuzla proved it in 52 s.
- **SAW proves a monomorphic copy, not the functor.**  SAW 1.6 turns a Cryptol functor's value
  parameter into two constants (the interface's `F4Params::mac` and the argument module's `mac`).
  Uninterpreting either leaves the other, and a correct property fails (P010 did).  So `run.sh`
  makes a copy of `F4.cry` and `F4Props.cry` in which the interface import is replaced by a concrete
  payload type and a placeholder `mac` defined in the module, and SAW proves that.  The text is
  otherwise identical, and the original is typechecked abstractly first.

## Mutants

`./mutants.sh` copies this folder, applies one edit to `F4.cry`, and runs two judges on the copy:
the proofs (`SIZES='2 16' SKIP_TRACES=1 ./run.sh`) and the six integrity traces.  A control run on
an unchanged copy comes first and passes both.  Result (8 Dec 2026): every mutant is rejected by
the proofs, at the property shown.  The traces miss two, as expected, because no integrity trace
exercises those behaviors.

| Mutant | Change | Proofs | Traces |
|---|---|---|---|
| control | none | pass | pass |
| SL-CRY-M101 | wrap tags ACKs under the data key | rejected, P011 | rejected |
| SL-CRY-M102 | an ADATA tagged under the ACK key also passes | rejected, P020 | rejected |
| SL-CRY-M103 | ABORT one failure late | rejected, P003 | rejected |
| SL-CRY-M104 | a PASS resets the count | rejected, P025 | rejected |
| SL-CRY-M105 | ERROR counts as a failure | rejected, P025 | rejected |
| SL-CRY-M106 | the data tag does not cover the block number | rejected, P010 | rejected |
| SL-CRY-M107 | a plain DATA passes | rejected, P023 | rejected |
| SL-CRY-M108 | F1 is given the ADATA itself | rejected, P022 | rejected |
| SL-CRY-M109 | wipe leaves the ACK key | rejected, P040 | survives (no trace calls wipe) |
| SL-CRY-M110 | the model reads a payload octet | rejected by the abstract typecheck | not run |
| SL-CRY-M111 | a bad-tag ADATA is refused (E_STATE), not counted | rejected, P020 | rejected |
| SL-CRY-M112 | a bad-tag AACK is refused (E_STATE), not counted | rejected, P021 | rejected |
| SL-CRY-M113 | a refused init keeps both keys | rejected, P002 | survives (no trace has auth_failure_max 0) |
| SL-CRY-M114 | init accepts auth_failure_max above PQT-PAR-07 | rejected, P002 | rejected (PQT-TR-F4-003 sets 10) |

M110 is the check on the size argument: a model that inspects the payload must fail to typecheck
against the abstract `Payload`, and it does.
