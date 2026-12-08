# Domain · The PQ-TFTP domain model in Alloy

**Status**: Experimental
**Date**: 2026-12-08
**Issue**: the epic, [#4](https://github.com/Sigil-Logic/NDIST2026/issues/4); no part's issue covers the vocabulary
**Tool**: Alloy 6.2.0, as installed on the NDIST server
**Source**: [`pq-tftp/icd/02-domain.md`](../../../pq-tftp/icd/02-domain.md), version 0.1.0, PQT-DOM-001 to PQT-DOM-065

---

Layer 2 of the Digital ICD is a semi-formal domain model: 65 terms, each
with a meaning in a sentence or two, a source, and the concept it
distills.  This directory turns that glossary into a formal model in Alloy,
and runs Alloy on it.  The aim is to check the vocabulary every part's
specification rests on: whether its meanings can hold together, and
whether each says what its authors meant.
No part is specified here.  The transfer machine, the codec, and the rest
are F1 to F6's work, and their issues are where that happens.

Every one of the 65 terms is traced to an Alloy element below.  Alloy
checks 62 commands against their expected results, and all 62 give them
([`RESULTS.md`](RESULTS.md)).  Nine of those commands are findings: places
where a meaning, read as written, does not agree with the meanings around
it.

## The method

Formal domain engineering, as done here, is six steps.  Each is visible in
the model, and each is a habit worth taking to any glossary.

1. **Classify each term.**  A term names a concept (a `sig`), a kind of
   another concept (`abstract sig` and `extends`, or a `one sig` for a
   fixed value), a property or an association (a field, with a
   multiplicity), something derived from the others (a `fun` or a `pred`),
   or something that changes (a `var` field, and a predicate per event).
   A term the formalism cannot state, such as "not secret", stays prose,
   and the model says so where the term would be.
2. **Restate each constraining sentence as a fact.**  Every fact names the
   entry it comes from, so a reader can check the restatement against the
   prose.  The absence of a field is a statement too: an ERROR here has no
   message text, so nothing in the model can depend on one, as PQT-DOM-014
   requires.
3. **Show the facts can hold.**  A `run` per situation the entries
   describe, each expected to find an instance.  A model whose facts
   contradict each other proves every claim, so these runs are what give
   the checks meaning.  See the first lesson below.
4. **Check what the entries claim.**  Where an entry says "so", "keeps",
   or "never", or where two entries together imply something, a `check`
   expects no counterexample.
5. **Read each entry literally, and check that reading.**  A
   counterexample means the model is wrong, or the entry is.  Deciding
   which is the work.  When it is the entry, the check stays in the model,
   expecting its counterexample, and the finding is written up below.
6. **Drop a clause, and see what breaks.**  A check that removes one
   clause of an entry and finds a counterexample shows what the clause is
   for.  A clause whose removal breaks nothing is either redundant or
   guarding something the model does not state.

Two structural choices follow from the glossary itself.  The modules are
ordered by dependency, not by the glossary's sections: PQT-DOM-005
(sender) is defined through PQT-DOM-012 (direction), which comes later, so
both sit in one module.  And the cryptography is a set of ideal functions,
as [A-01](../../../pq-tftp/ASSUMPTIONS.md) and PQT-DOM-060 say: each derived
value is a function of its inputs and injective in them, which pq.als
states as one `iff` per value.

## The commands

Each command's name says what it is for, and its `expect` says what Alloy
must find.  `check.sh` fails if a name and its expectation disagree.

| Name | Command | Expect | Meaning |
|---|---|---|---|
| `Show_...` | run | 1 | The facts admit this situation, so the facts it involves are not vacuous |
| `Claim_...` | check | 0 | What an entry says or implies holds within the scope |
| `Finding_...` | check | 1 | A literal reading of an entry that the other entries contradict: a finding |
| `Needed_...` | check | 1 | With one clause of an entry removed, a property it guards fails |

## Modules

| Module | Terms | What it holds | Commands |
|---|---|---|---|
| [`transfer.als`](transfer.als) | PQT-DOM-001 to 019, 021, 025, 026 | Parties, transport addresses, TIDs, packets, negotiation, the block arithmetic, and the outcome of each endpoint's ending | 17 |
| [`progress.als`](progress.als) | PQT-DOM-020, 022 to 024 | One sender over time, in Alloy 6's temporal logic: lockstep, retransmission, the timeout's backoff, timer generations | 9 |
| [`pq.als`](pq.als) | PQT-DOM-027 to 040, 060 | The handshake, the session, the transfer binding and keys, as ideal functions; protected files | 12 |
| [`firmware.als`](firmware.als) | PQT-DOM-041 to 055 | The verdict order, the boot control record's two copies, and the device's slots and floor over time | 14 |
| [`composition.als`](composition.als) | PQT-DOM-056 to 059, 061 to 065 | Parts and components, the product line's features, parameters, and profiles, transcribed from layers 4 and 5 and checked against their rules | 10 |

Numbers are scaled: Alloy's integers are a few bits wide, so the default
block size of 512 is 4, the largest block number is 7, and PQT-PAR-06's
five retransmissions are two.  The claims are about how quantities relate,
which scaling keeps.  The temporal modules check traces of up to 10
states; a claim there holds for every behavior of that length, and a
longer counterexample would be missed.

## Findings

None of these changes how anything behaves.  Each is a place where the
glossary, read as written, says less than, or other than, what the layers
around it say.  Several are settled by the design, and the glossary entry
has not caught up.

**`Finding_EndpointHasOneTransportAddress` (PQT-DOM-002).**  "Endpoint"
names one of the two parties to a transfer and, in the C API, that party's
transport address.  These are two concepts: a responder uses two transport
addresses in one transfer, port 69 for the request and its TID for
everything after.  The model has to keep them apart to state PQT-DOM-007
at all.  A separate term for the transport address, `pqt_endpoint`, would
fix it.

**`Finding_TIDsAloneKeepTransfersApart` (PQT-DOM-007).**  "A TID keeps
transfers from colliding" holds only if the TIDs in use at one address
differ, and a responder's TID is not port 69.  The entry says the TID is
freshly chosen, and PQT-REQ-201 says fresh means drawn at random; random
choice makes a collision unlikely, and the socket layer, which refuses to
bind a port already in use, rules it out.  The entry could say which it
relies on.  `FreshTIDs` in `transfer.als` states the invariant, and with
it `Claim_FreshTIDsKeepTransfersApart` holds.

**`Finding_AckZeroAnswersOnlyOptionFreeWrq` (PQT-DOM-010).**  "ACK 0
answers an option-free WRQ, or acknowledges an OACK to an RRQ."  It also
answers a WRQ whose options the responder omitted: PQT-DOM-018 sends an
OACK only when an option is accepted.  "A WRQ none of whose options is
accepted" would cover both.

**`Finding_ATransferHasOneOutcome` (PQT-DOM-001).**  A transfer goes "from
the request to exactly one outcome", but PQT-DOM-026 gives each endpoint
its own, and the two can differ.  `Show_ReceiverCompletedSenderAbandoned`
is the case PQT-REQ-212's note describes: the final ACK is lost every
time, the receiver's dally ends, completed, and the sender's
retransmissions run out, abandoned.  The requirement is right, and
PQT-DOM-001 should say "exactly one outcome at each endpoint".

**`Finding_SenderCompletesOnlyIfReceiverDoes` (PQT-DOM-025, PQT-DOM-026).**
PQT-DOM-025 starts the dally after the receiver acknowledges the final
block.  PQT-DOM-026 lets a failure to store the final block be reported
during the dally, and end it aborted.  Together they describe a final
block acknowledged and never stored, and a sender that completes while its
receiver aborts.  The design rules this out: 06-design.md D-F1-1 enters
the machine's `DALLY` state with the final `DELIVER`, and the driver sends
the ACK only after the block is stored ([A-11](../../../pq-tftp/ASSUMPTIONS.md)),
so a failed store sends no ACK.  The glossary's dally starts one action
later than the design's.  PQT-DOM-025 could start the dally when the
receiver accepts the final block.

**`Finding_EveryAlterationChangesTheKeys` (PQT-DOM-035).**  "If anyone
alters the request or the OACK in flight, the two ends derive different
keys."  A change that canonical form erases, the case of the mode or the
order of the options, leaves the keys equal.  06-design.md D-F3-3 says
exactly this, and why it needs no protection;
`Claim_AlteredMeaningChangesTheKeys` checks the precise version.  The
entry could say "alters the meaning of".

**`Finding_CurrentRecordIsDefined` (PQT-DOM-050).**  "The valid copy with
the greater sequence number is current" names no copy when both are valid
with equal numbers.  06-design.md D-F6-1 picks copy 0, and
`Claim_CurrentRecordIsDefinedByTheDesign` checks that this always names
one.  The entry could add the tie.

**`Finding_EverySubstrateElementIsAComponent` (PQT-DOM-057, 058, 059).**
PQT-DOM-058 counts storage in the substrate beside the crypto provider and
the drivers.  PQT-DOM-057 says the substrate is realized by components,
and 05-architecture.md has no storage component; PQT-DOM-059 says the
driver owns storage.  The model follows PQT-DOM-059.  PQT-DOM-058 could
say "the crypto provider and the drivers, which own storage".

**`Finding_GoverningIsByFeature` (PQT-DOM-063, 04-product-line.md).**  The
legend of the build-parameter table says a value marked `*` "governs
nothing in that build, because its feature is not selected".  PQT-PRF-2
marks PQT-PAR-08 with `*` although it selects PQ, PQT-PAR-08's feature;
its Binds line gives the real reason, "because a device holds no session
table".  The legend could add "or its role does not use it".

## Traceability

Every term of 02-domain.md, and where the model has it.  "Named" means the
model has the concept and states no constraint on it, and says why.

| Term | Alloy | Notes |
|---|---|---|
| PQT-DOM-001 transfer | `transfer/Transfer` | Finding on "exactly one outcome" |
| PQT-DOM-002 endpoint | `transfer/Party`; `used[t, p]` for the transport address | Finding: two concepts |
| PQT-DOM-003 initiator | `Transfer.initiator`; fact `Demonstrator` | |
| PQT-DOM-004 responder | `Transfer.responder`; `Port69` | |
| PQT-DOM-005 sender | `sender[t]` | |
| PQT-DOM-006 receiver | `receiver[t]` | |
| PQT-DOM-007 TID | `itid`, `rtid`; `FreshTIDs`; `Collide` | Finding on what freshness gives |
| PQT-DOM-008 request | `Request` | Option values are abstracted to names |
| PQT-DOM-009 block | `blocks`, `offset`, `blockSize` | |
| PQT-DOM-010 block number | `Data.dblock`, `Ack.ablock`; `MAX_BLOCK` | Finding on ACK 0 |
| PQT-DOM-011 mode | `Mode` | |
| PQT-DOM-012 direction | `Direction`; `direction[t]` | |
| PQT-DOM-013 packet, opcode | `Packet`, `Opcode`, `Datagram` | |
| PQT-DOM-014 ERROR code | `Error.code` | No message text, by design |
| PQT-DOM-015 malformed datagram | `malformed` | |
| PQT-DOM-016 option | `OptionName`; `KNOWN_OPTIONS` | |
| PQT-DOM-017 negotiation | `Agreed`; fact `Negotiation` | |
| PQT-DOM-018 OACK | `Oack`; fact `FirstReply` | |
| PQT-DOM-019 blksize | `Agreed.blksize`; `DEFAULT_BLKSIZE` | |
| PQT-DOM-020 lockstep | `progress/send`; `Claim_Lockstep` | |
| PQT-DOM-021 final block | `final` | |
| PQT-DOM-022 retransmission | `timerEvent`; `RETRANSMIT_MAX` | |
| PQT-DOM-023 retransmission timeout | `S.rto`; `RTO_MIN`, `RTO_MAX` | The estimator's arithmetic is F1's; a sample sets any value in bounds |
| PQT-DOM-024 timer generation | `S.gen`, `S.armed`; `actsOn` | `Needed_ArmedClause` |
| PQT-DOM-025 dally | `DallyEnding`, `AckedFinal` | Finding on when it starts |
| PQT-DOM-026 outcome | `Outcome`, `Ending`; fact `Endings` | |
| PQT-DOM-027 trust anchor | `pq/TrustAnchor` | Named: immutable because nothing can change it; "not secret" is not stated |
| PQT-DOM-028 KEM | fact `Ideal_KEM` | |
| PQT-DOM-029 handshake | `Handshake`, `HView` | |
| PQT-DOM-030 transcript hash | `HView.th`; fact `Ideal_Transcript` | |
| PQT-DOM-031 session | `Table`; `HView.ks` | Eviction and lifetime are changes of state, left to F3 |
| PQT-DOM-032 session id | `HView.sid`; fact `Ideal_Sid` | Treated as injective, which holds up to a 64-bit collision |
| PQT-DOM-033 key confirmation | `HView.confirm`; `established` | |
| PQT-DOM-034 transfer nonce | `AuthTransfer.xnonce`; fact `FreshNonces` | `Needed_FreshNonceClause` |
| PQT-DOM-035 transfer binding | `XView.b`; fact `Ideal_Binding` | Finding on "alters" |
| PQT-DOM-036 transfer keys | `XView.kdata`, `XView.kack` | Wiping is not modeled |
| PQT-DOM-037 tag | Named | The model stops at the keys; tags are F4's |
| PQT-DOM-038 ADATA, AACK | `transfer/ADATA`, `transfer/AACK` | Opcodes only |
| PQT-DOM-039 authenticated transfer | `AuthTransfer`; fact `AuthTransfers` | |
| PQT-DOM-040 protected file | `Protected`; fact `ProtectedFiles` | |
| PQT-DOM-041 firmware container | `firmware/Image` | The header's claims; the octet layout is F5's |
| PQT-DOM-042 device class | `DeviceClass` | |
| PQT-DOM-043 version | `Image.version` | |
| PQT-DOM-044 security epoch | `Image.epoch`; `AcceptEpochClause` | |
| PQT-DOM-045 rollback floor | `D.floor`; `BootEpochClause` | |
| PQT-DOM-046 acceptance verdict | `Verdict`, `Judgment`; fact `FirstRefusal` | |
| PQT-DOM-047 slot | `Slot` | |
| PQT-DOM-048 active slot | `D.active` | |
| PQT-DOM-049 pending slot | `D.pending` | |
| PQT-DOM-050 boot control record | `Copy`, `Record`, `Stored`; `D.valid` | Finding on the tie; the 36 octets and the CRC are F6's |
| PQT-DOM-051 update agent | `install`, `installFails` | |
| PQT-DOM-052 boot selector | `boot` | |
| PQT-DOM-053 trial boot | `D.trials`, `D.runs`; `TRIAL_BOOTS` | Power loss within a step is not modeled |
| PQT-DOM-054 commit | `commit` | |
| PQT-DOM-055 recovery | `boot` with no `D.booted'` | `Claim_NeverRecovery` |
| PQT-DOM-056 part | `composition/Part` | |
| PQT-DOM-057 component | `Component`; fact `ArchitectureTable` | |
| PQT-DOM-058 substrate | `SubstrateElement` | Finding on storage |
| PQT-DOM-059 driver | `Drivers`; `Owner.owns` | |
| PQT-DOM-060 crypto provider | the `Ideal_` facts of `pq.als`; `CryptoProvider` | |
| PQT-DOM-061 step, event, action | `Step` | |
| PQT-DOM-062 trace | `Trace`; fact `OnePartPerTrace` | |
| PQT-DOM-063 build parameter | `Parameter`; `Build.governing` | Finding on the legend |
| PQT-DOM-064 product-line feature | `Feature`; `bitValue` | |
| PQT-DOM-065 profile | `PRF1` to `PRF4`; fact `ProfileTable` | |

## Assumptions

- [A-01](../../../pq-tftp/ASSUMPTIONS.md): the cryptography is ideal.  Every
  `Ideal_` fact in `pq.als` is this assumption, made precise for one value.
- [A-02](../../../pq-tftp/ASSUMPTIONS.md): randomness is fresh.  The model
  states what freshness is relied on for: `FreshTIDs`, `FreshNonces`, and
  the device's distinct ciphertexts in `Ideal_KEM`.
- [A-10](../../../pq-tftp/ASSUMPTIONS.md): the network may alter anything.
  In `pq.als` the server's view of a KEMINIT or a request may differ from
  what the device sent, and a KEMREPLY may carry any confirmation some
  server computed, or one nobody did.
- [A-11](../../../pq-tftp/ASSUMPTIONS.md): the driver performs actions in
  order.  The finding on the dally is the place where it matters.
- Not in `ASSUMPTIONS.md`: Alloy's checks are bounded.  A `Claim_` holds
  for every instance within the command's scope, and for traces of up to
  10 states in the temporal modules.

## Results

[`RESULTS.md`](RESULTS.md) records a run of `check.sh` on the NDIST server.
All 62 commands give their expected results: 15 `Show_` runs find their
instances, 35 `Claim_` checks find no counterexample, and the 9 `Finding_`
and 3 `Needed_` checks find theirs.

## Files

| File | What it is |
|---|---|
| `transfer.als`, `progress.als`, `pq.als`, `firmware.als`, `composition.als` | The model |
| `check.sh` | Runs every command and judges it against its `expect`; prints `RESULTS.md` |
| `RESULTS.md` | The record of a run |

## Running it

On the NDIST server, from a checkout of this repository:

```bash
bash work/domain/kiniry-alloy/check.sh > /tmp/RESULTS.md
```

It takes about two minutes, most of it in `progress.als`.  Elsewhere, point
`ALLOY_JAR` at Alloy 6.2's jar.  To see an instance or a counterexample,
open a module in Alloy's GUI on your own machine, choose a command from
the Execute menu, and show it.  The counterexample of a `Finding_` check is
the quickest way into what the finding means.

## Lessons

- **A check is only as good as the runs beside it.**  In the first version
  of `pq.als`, every command ran at scope 3.  An authenticated transfer
  has two views, one per end, and scope 3 allows three views in all, so no
  instance had two transfers, and every claim about two transfers held
  vacuously.
  `Show_OneSessionTwoTransfers` found no instance, which is how it showed
  up.  The scopes now leave room, and the run finds one.
- **A counterexample can be the model's fault.**  The first `FreshTIDs`
  required distinct TIDs per party, and `Claim_FreshTIDsKeepTransfersApart`
  failed: two devices behind one address chose the same port.  That was a
  mistake in the model, since ports are unique per address, and the fix
  went into the model.  A finding is a counterexample that survives this
  question.
- **Integer width is most of the cost.**  `transfer.als`'s block checks
  took about 145 s at 8-bit integers and take under 3 s at 6 bits over a smaller
  range; `firmware.als` went from 311 s at 5 bits to 32 s at 4.  Pick the
  smallest width the claims need, and keep the ranges inside it, so that
  no arithmetic overflows.
- **Alloy's receipt leaves out `expect 0`.**  `check.sh` reads each
  command's expectation from the source for that reason.  `seq` and
  `steps` are keywords in Alloy 6, and cannot be field names.

## How this work was done

As the top-level README's
[Contributing from your fork](../../../README.md#contributing-from-your-fork)
describes: a fork, a branch `work/domain-alloy` from the parent's `main`,
iteration with a local Alloy 6.2.0 (the same version the server has), a run
of `check.sh` as `ndist` on the NDIST server committed as `RESULTS.md`, and
a pull request from the fork.
