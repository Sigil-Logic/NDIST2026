module transfer

/*
 * The PQ-TFTP domain model in Alloy, module 1 of 5: the base protocol.
 * It formalizes pq-tftp/icd/02-domain.md, PQT-DOM-001 to PQT-DOM-019,
 * PQT-DOM-021, PQT-DOM-025, and PQT-DOM-026.  The dynamic terms,
 * PQT-DOM-020 and PQT-DOM-022 to PQT-DOM-024, are in progress.als.
 *
 * How to read it.  Each signature, field, and fact names the entry it
 * comes from, and a fact restates a sentence of that entry's Meaning.
 * Commands come in three kinds, and each states its expected outcome:
 *
 *   run   Show_...     expect 1   the facts admit this situation, so the
 *                                 facts it touches are not vacuous;
 *   check Claim_...    expect 0   something an entry says or implies, and
 *                                 the facts entail it within the scope;
 *   check Finding_...  expect 1   a reading of an entry that the other
 *                                 entries do not support.  Its
 *                                 counterexample is a finding, written up
 *                                 in README.md under the same name.
 *
 * Numbers are scaled.  Alloy's integers are a few bits wide, so the
 * default block size of 512 octets is 4 here, and the largest block
 * number, 65535, is 7.  The checks are about how the quantities relate,
 * which the scaling keeps.
 */

------------------------------------------------------------------------
-- Scaled constants

fun DEFAULT_BLKSIZE: Int { 4 }   -- 512 octets, PQT-DOM-019
fun MAX_BLOCK: Int { 7 }         -- 65535, the largest 16-bit block number, PQT-DOM-010

------------------------------------------------------------------------
-- The transfer and its roles: PQT-DOM-001 to PQT-DOM-007

/*
 * PQT-DOM-002 gives "endpoint" two meanings: one of the two parties to a
 * transfer, and, in the C API, that party's transport address.  The model
 * needs both and keeps them apart.  A Party is an endpoint in the first
 * sense.  A transport address is an (Address, Port) pair.  The check
 * Finding_EndpointHasOneTransportAddress shows why they cannot be one
 * concept.
 */
sig Address {}                                -- an IPv4 or IPv6 address
sig Port {}                                   -- a UDP port
one sig Port69 extends Port {}                -- where requests go, PQT-DOM-004

abstract sig Party { addr: one Address }      -- PQT-DOM-002, an endpoint as a party
sig Device, Server extends Party {}           -- PQT-DOM-003, PQT-DOM-004: "in this demonstrator"

abstract sig Direction {}
one sig Read, Write extends Direction {}      -- PQT-DOM-012

-- PQT-DOM-001: one movement of one file between an initiator and a
-- responder, carried by one pair of TIDs.
sig Transfer {
  initiator: one Party,                       -- PQT-DOM-003
  responder: one Party,                       -- PQT-DOM-004
  file:      one File,                        -- the file whose contents move
  request:   one Request,                     -- PQT-DOM-008, the packet that opens it
  itid:      one Port,                        -- PQT-DOM-007, the initiator's TID
  rtid:      one Port,                        -- PQT-DOM-007, the responder's TID
  agreed:    one Agreed,                      -- PQT-DOM-017, the agreed parameters
  firstReply: one Packet                      -- PQT-DOM-018, PQT-DOM-010
}

fact TwoParties {                             -- PQT-DOM-001, PQT-DOM-002
  all t: Transfer | t.initiator != t.responder
}

fact Demonstrator {                           -- PQT-DOM-003, PQT-DOM-004
  Transfer.initiator in Device
  Transfer.responder in Server
}

fact OwnRequest {                             -- PQT-DOM-008: each transfer is opened by its own request
  request in Transfer lone -> Request
  firstReply in Transfer lone -> Packet
}

-- PQT-DOM-012: direction is read for an RRQ and write for a WRQ.
fun direction[t: Transfer]: Direction {
  t.request.opcode = RRQ => Read else Write
}

-- PQT-DOM-005: the sender is the responder on a read, the initiator on a write.
fun sender[t: Transfer]: Party {
  direction[t] = Read => t.responder else t.initiator
}

-- PQT-DOM-006: the receiver is the initiator on a read, the responder on a write.
fun receiver[t: Transfer]: Party {
  direction[t] = Read => t.initiator else t.responder
}

-- PQT-DOM-007: the transport addresses a party uses in a transfer.  The
-- request goes to the responder's port 69 and the responder answers from
-- its TID; the initiator uses one TID throughout.
fun used[t: Transfer, p: Party]: Address -> Port {
  p = t.initiator => p.addr -> t.itid
  else p.addr -> (Port69 + t.rtid)
}

/*
 * PQT-DOM-007 says the responder answers "from a freshly chosen TID", and
 * that "a TID keeps transfers from colliding".  Fresh means drawn at
 * random (PQT-REQ-201), which is not a relation between values, so the
 * model states what freshness is relied on for.  The live transfers at
 * one address use distinct TIDs, and a responder's TID is not port 69,
 * where it goes on listening for requests.  The model's Transfer atoms
 * are the transfers live at one moment.  Distinct per party would not be
 * enough: two parties may share an address, as two devices behind one
 * NAT do, and the first version of this predicate, written per party,
 * let them collide.
 */
pred FreshTIDs {
  all t: Transfer | t.rtid != Port69
  all disj t, u: Transfer |
    (t.initiator.addr = u.initiator.addr => t.itid != u.itid) and
    (t.responder.addr = u.responder.addr => t.rtid != u.rtid)
}

-- Two transfers collide when a datagram could belong to either: the same
-- transport address at each end.
pred Collide[t, u: Transfer] {
  t.initiator.addr = u.initiator.addr and t.itid = u.itid
  t.responder.addr = u.responder.addr and t.rtid = u.rtid
}

------------------------------------------------------------------------
-- Packets and fields: PQT-DOM-008 to PQT-DOM-015

abstract sig Opcode {}                                        -- PQT-DOM-013
one sig RRQ, WRQ, DATA, ACK, ERROR, OACK extends Opcode {}    -- 1 to 5 (RFC 1350), 6 (RFC 2347)
one sig KEMINIT, KEMREPLY, ADATA, AACK extends Opcode {}      -- a PQ build's, D-F2-2
fun PQ_OPCODES: set Opcode { KEMINIT + KEMREPLY + ADATA + AACK }

abstract sig Mode {}                                          -- PQT-DOM-011
one sig Netascii, Octet, Mail extends Mode {}

abstract sig OptionName {}                                    -- PQT-DOM-016
one sig Blksize, Timeout, Tsize, Pqsid, Pqnonce extends OptionName {}
sig OtherOption extends OptionName {}                         -- any name this design does not know
fun KNOWN_OPTIONS: set OptionName { Blksize + Timeout + Tsize + Pqsid + Pqnonce }

sig File { length: one Int } { length >= 0 }
sig Filename {}

-- PQT-DOM-013: one TFTP message.  PQT-DOM-015: a datagram decodes to at
-- most one packet, and a malformed one decodes to none.
abstract sig Packet { opcode: one Opcode }
sig Datagram { decodes: lone Packet }
fun malformed: set Datagram { { d: Datagram | no d.decodes } }

-- PQT-DOM-008: opcode 1 or 2, a filename, a mode, and option pairs.  Option
-- values are abstracted away; the names are what this module needs.
sig Request extends Packet {
  filename: one Filename,
  mode:     one Mode,
  options:  set OptionName
} { opcode in RRQ + WRQ }

-- PQT-DOM-009, PQT-DOM-010: a DATA carries a block number and a payload
-- of `payload` octets; an ACK carries the block number it acknowledges.
sig Data extends Packet { dblock: one Int, payload: one Int } {
  opcode = DATA
  dblock >= 1 and dblock <= MAX_BLOCK
  payload >= 0
}
sig Ack extends Packet { ablock: one Int } {
  opcode = ACK
  ablock >= 0 and ablock <= MAX_BLOCK
}

-- PQT-DOM-014: codes 0 to 7 from RFC 1350 and 8 from RFC 2347.  The model
-- gives an ERROR no message text, so nothing in it can depend on one.
sig Error extends Packet { code: one Int } {
  opcode = ERROR
  code >= 0 and code <= 8
}

-- PQT-DOM-018: the options the responder accepted.
sig Oack extends Packet { named: some OptionName } { opcode = OACK }

------------------------------------------------------------------------
-- Negotiation: PQT-DOM-016 to PQT-DOM-019

sig Agreed {
  accepted: set OptionName,                   -- PQT-DOM-017, which options the OACK named
  blksize:  one Int                           -- PQT-DOM-019
} { blksize >= 1 }

fact Negotiation {
  all t: Transfer {
    -- PQT-DOM-016, PQT-DOM-017: the responder accepts some of the options
    -- the request proposed and omits the rest, and omits every name it
    -- does not know.
    t.agreed.accepted in t.request.options & KNOWN_OPTIONS
    -- PQT-DOM-017, PQT-DOM-019: an omitted blksize takes its default.
    Blksize not in t.agreed.accepted => t.agreed.blksize = DEFAULT_BLKSIZE
  }
  agreed in Transfer lone -> Agreed
}

-- PQT-DOM-018: an OACK is the first reply exactly when an option was
-- accepted, and names exactly the accepted options.  Otherwise the first
-- reply is DATA 1 on a read and ACK 0 on a write (PQT-DOM-010).
fact FirstReply {
  all t: Transfer {
    some t.agreed.accepted => (t.firstReply in Oack and t.firstReply.named = t.agreed.accepted)
    no t.agreed.accepted => {
      direction[t] = Read  => (t.firstReply in Data and t.firstReply.dblock = 1)
      direction[t] = Write => (t.firstReply in Ack  and t.firstReply.ablock = 0)
    }
  }
}

------------------------------------------------------------------------
-- Blocks: PQT-DOM-009, PQT-DOM-010, PQT-DOM-021

-- How many DATA packets carry a file of `len` octets at blksize `b`:
-- every full block, then one short final block, possibly empty.
fun blocks[len, b: Int]: Int { add[div[len, b], 1] }

-- PQT-DOM-009: block n begins at the file's octet (n - 1) x blksize.
fun offset[b, n: Int]: Int { mul[sub[n, 1], b] }

-- The payload of block n: a full block, or what is left of the file.
fun blockSize[len, b, n: Int]: Int {
  let rest = sub[len, offset[b, n]] | rest < b => rest else b
}

-- PQT-DOM-021: the final block is the one whose payload is shorter than b.
pred final[len, b, n: Int] { blockSize[len, b, n] < b }

-- The range the block checks quantify over: files of up to 11 octets at
-- block sizes of 1 to 4, chosen so that no arithmetic in them overflows
-- at 6-bit integers (-32 to 31).  At blksize 1 a file needs more than
-- MAX_BLOCK blocks, so the no-wrap check has cases on both sides.
pred inRange[len, b: Int] { len >= 0 and len <= 11 and b >= 1 and b <= 4 }

------------------------------------------------------------------------
-- Endings: PQT-DOM-025, PQT-DOM-026

abstract sig Outcome {}                                       -- PQT-DOM-026
one sig Completed, Abandoned, Aborted extends Outcome {}

-- What ended a party's part in a transfer.  The causes are the ones
-- PQT-DOM-026 names.
abstract sig Cause {}
one sig FinalAckReceived, DallyEnded, ErrorReceived, ErrorSent,
        Cancelled, RetransmitsExhausted, StoreFailed extends Cause {}

sig Ending {
  of:      one Transfer,
  at:      one Party,
  cause:   one Cause,
  outcome: one Outcome
}
sig DallyEnding in Ending {}                  -- endings that came during the dally

-- PQT-DOM-001 and PQT-DOM-026 together: the final block, and whether the
-- receiver acknowledged it.
sig AckedFinal in Transfer {}                 -- the receiver sent the final ACK

fact Endings {
  all e: Ending | e.at in e.of.initiator + e.of.responder
  all t: Transfer, p: Party | lone e: Ending | e.of = t and e.at = p     -- "each ends exactly once"

  -- PQT-DOM-005, PQT-DOM-006: only a sender receives ACKs; only a receiver
  -- dallies or stores blocks.
  all e: Ending | e.cause = FinalAckReceived => e.at = sender[e.of]
  all e: Ending | e.cause in DallyEnded + StoreFailed => e.at = receiver[e.of]
  all e: DallyEnding | e.at = receiver[e.of]

  -- PQT-DOM-025: the dally is the interval after the receiver acknowledges
  -- the final block.  It ends when the interval does, or on an ERROR, a
  -- cancel, or a failure to store the final block (PQT-DOM-026).  The
  -- dally resends an ACK only on a repeated final block, so it has no
  -- retransmissions to exhaust.
  all e: DallyEnding | e.of in AckedFinal
  all e: DallyEnding | e.cause in DallyEnded + ErrorReceived + Cancelled + StoreFailed
  all e: Ending | e.cause = DallyEnded => e in DallyEnding
  -- Once the receiver has acknowledged the final block, its part ends in
  -- the dally.
  all e: Ending | (e.of in AckedFinal and e.at = receiver[e.of]) => e in DallyEnding

  -- PQT-DOM-026: a sender completes on the final ACK, which the receiver
  -- must have sent.
  all e: Ending | e.cause = FinalAckReceived => e.of in AckedFinal

  -- PQT-DOM-026: the outcome of each ending.
  all e: Ending {
    e.outcome = Completed iff
      (e.cause = FinalAckReceived or
       (e in DallyEnding and e.cause in DallyEnded + ErrorReceived + Cancelled))
    e.outcome = Abandoned iff e.cause = RetransmitsExhausted
  }
}

------------------------------------------------------------------------
-- Commands

-- Consistency: a write in which both parties end, with every concept of
-- the module in use.
run Show_WriteWithOack {
  some t: Transfer | direction[t] = Write and t.firstReply in Oack
    and some e: Ending | e.of = t
} for 4 but 5 Int expect 1

run Show_ReadWithoutOptions {
  some t: Transfer | direction[t] = Read and no t.request.options
} for 3 but 5 Int expect 1

-- PQT-DOM-005, PQT-DOM-006: the sender and the receiver are the two
-- parties, one each.
check Claim_SenderAndReceiverPartitionTheParties {
  all t: Transfer |
    sender[t] != receiver[t] and sender[t] + receiver[t] = t.initiator + t.responder
} for 4 but 5 Int expect 0

-- PQT-DOM-003, PQT-DOM-012: "A firmware update is a read", so the device
-- receives the image.
check Claim_DeviceReceivesOnARead {
  all t: Transfer | direction[t] = Read => receiver[t] in Device
} for 4 but 5 Int expect 0

-- PQT-DOM-002: an endpoint's transport address.  The responder uses two
-- in one transfer, port 69 and its TID.
check Finding_EndpointHasOneTransportAddress {
  FreshTIDs => all t: Transfer | one used[t, t.responder]
} for 3 but 5 Int expect 1

-- PQT-DOM-007: "A TID keeps transfers from colliding."  It does once the
-- TIDs are fresh, and nothing in layer 2 says what fresh excludes.
check Claim_FreshTIDsKeepTransfersApart {
  FreshTIDs => no disj t, u: Transfer | Collide[t, u]
} for 4 but 5 Int expect 0

check Finding_TIDsAloneKeepTransfersApart {
  no disj t, u: Transfer | Collide[t, u]
} for 4 but 5 Int expect 1

-- PQT-DOM-010: "ACK 0 answers an option-free WRQ."  Read as the only WRQ
-- that ACK 0 answers, it is too narrow: PQT-DOM-018 sends no OACK when
-- every option is omitted, so ACK 0 also answers a WRQ whose options
-- the responder omitted.
check Finding_AckZeroAnswersOnlyOptionFreeWrq {
  all t: Transfer |
    (direction[t] = Write and t.firstReply in Ack) => no t.request.options
} for 3 but 5 Int expect 1

-- PQT-DOM-010, PQT-DOM-018: the first reply is DATA 1, ACK 0, or an OACK.
check Claim_FirstReplyIsOneOfThree {
  all t: Transfer |
    (t.firstReply in Data and t.firstReply.dblock = 1) or
    (t.firstReply in Ack and t.firstReply.ablock = 0) or
    t.firstReply in Oack
} for 4 but 5 Int expect 0

-- PQT-DOM-021: the final block is short, and it is the only short block.
check Claim_OnlyTheFinalBlockIsShort {
  all len, b: Int | inRange[len, b] => {
    final[len, b, blocks[len, b]]
    all n: Int | (n >= 1 and n < blocks[len, b]) => not final[len, b, n]
    blockSize[len, b, blocks[len, b]] >= 0
  }
} for 1 but 6 Int expect 0

-- PQT-DOM-009: the blocks, at their offsets, carry exactly the file.
check Claim_BlocksCarryTheFile {
  all len, b: Int | inRange[len, b] =>
    (sum n: { i: Int | i >= 1 and i <= blocks[len, b] } | blockSize[len, b, n]) = len
} for 1 but 6 Int expect 0

-- PQT-DOM-021: "A file whose length is a multiple of blksize ends with an
-- empty final block."
check Claim_MultipleEndsWithEmptyBlock {
  all len, b: Int | (inRange[len, b] and rem[len, b] = 0) =>
    blockSize[len, b, blocks[len, b]] = 0
} for 1 but 6 Int expect 0

-- PQT-DOM-010: block numbers never wrap.  A file fits in MAX_BLOCK blocks
-- exactly when it is at most MAX_BLOCK x blksize - 1 octets, the bound
-- 06-design.md D-F1-4 check 8 applies at the responder.
check Claim_NoWrapIsASizeBound {
  all len, b: Int | inRange[len, b] =>
    (blocks[len, b] <= MAX_BLOCK iff len <= sub[mul[MAX_BLOCK, b], 1])
} for 1 but 6 Int expect 0

-- PQT-DOM-001: a transfer goes "from the request to exactly one outcome".
-- PQT-DOM-026 gives each endpoint its own outcome, and the two can differ:
-- a receiver whose dally ends is completed while a sender that never got
-- the final ACK is abandoned.
check Finding_ATransferHasOneOutcome {
  all t: Transfer | lone (of.t).outcome
} for 4 but 5 Int expect 1

-- The pair the finding names: the final ACK is lost every time, the
-- receiver's dally ends, and the sender's retransmissions run out.
run Show_ReceiverCompletedSenderAbandoned {
  some e, f: Ending | e.of = f.of and e.at = sender[e.of] and f.at = receiver[f.of]
    and e.cause = RetransmitsExhausted and f.cause = DallyEnded
} for 4 but 5 Int expect 1

-- Nothing is acknowledged before it is stored (05-architecture.md, the
-- device composition, step 4).  PQT-DOM-025 starts the dally after the
-- final ACK, and PQT-DOM-026 lets a failure to store the final block be
-- reported during the dally, so together they describe a final block
-- acknowledged and never stored, and a sender that completes while its
-- receiver aborts.
check Finding_SenderCompletesOnlyIfReceiverDoes {
  all e, f: Ending | (e.of = f.of and e.at = sender[e.of] and f.at = receiver[f.of]
                      and e.outcome = Completed) => f.outcome = Completed
} for 4 but 5 Int expect 1

-- PQT-DOM-026: retransmission exhaustion is abandoned, never aborted, and
-- an ending in the dally is never abandoned.
check Claim_ExhaustionIsAbandoned {
  all e: Ending | e.cause = RetransmitsExhausted iff e.outcome = Abandoned
  no e: DallyEnding | e.outcome = Abandoned
} for 4 but 5 Int expect 0
