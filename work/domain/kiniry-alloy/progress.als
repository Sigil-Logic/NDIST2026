module progress

/*
 * The PQ-TFTP domain model in Alloy, module 2 of 5: progress.
 * It formalizes pq-tftp/icd/02-domain.md PQT-DOM-020 and PQT-DOM-022 to
 * PQT-DOM-024, the terms that describe behavior over time, with Alloy 6's
 * mutable fields and temporal operators.
 *
 * The subject is one sender after negotiation: it sends a block, waits
 * for its ACK under a timer, retransmits when the timer expires, and gives
 * up when its retransmissions run out.  This is the domain's account of
 * those words, not the transfer machine: 06-design.md D-F1-1 is that, and
 * F1 is the exercise that specifies it.
 *
 * The command kinds are those of transfer.als, and one more:
 *
 *   check Needed_...   expect 1   a clause of an entry is dropped, and a
 *                                 property the entry is there to give
 *                                 fails.  The counterexample shows what
 *                                 the clause is for.
 *
 * Numbers are scaled: PQT-PAR-06 allows 5 retransmissions in every
 * profile, and 2 here.
 */

------------------------------------------------------------------------
-- Scaled constants

fun RETRANSMIT_MAX: Int { 2 }   -- PQT-PAR-06, retransmissions per packet
fun RTO_MIN: Int { 1 }          -- the configured bounds on the timeout,
fun RTO_MAX: Int { 8 }          -- PQT-DOM-023

------------------------------------------------------------------------
-- The clauses of PQT-DOM-024 that the Needed_ check can drop

abstract sig Clause {}
one sig ArmedClause extends Clause {}   -- "only if a timer is armed"
one sig Config { clauses: set Clause }
pred Entries { ArmedClause in Config.clauses }   -- the entries as written

------------------------------------------------------------------------
-- State

abstract sig Status {}
one sig Ready, Waiting, Over extends Status {}

one sig S {
  var status: one Status,
  var acked:  one Int,    -- the highest block whose ACK has arrived; 0 at first
  var last:   one Int,    -- the block sent most recently
  var tries:  one Int,    -- PQT-DOM-022: retransmissions of the last block
  var rto:    one Int,    -- PQT-DOM-023
  var gen:    one Int,    -- PQT-DOM-024: the generation of the last SET_TIMER
  var armed:  lone Int    -- the generation of the armed timer, if one is armed
}

pred init {
  S.status = Ready
  S.acked = 0 and S.last = 0 and S.tries = 0
  S.rto >= RTO_MIN and S.rto <= RTO_MAX
  S.gen = 0 and no S.armed     -- the first SET_TIMER carries 1
}

-- Every field the step does not name keeps its value.
pred keep[fs: set Field] {
  FStatus in fs or S.status' = S.status
  FAcked  in fs or S.acked'  = S.acked
  FLast   in fs or S.last'   = S.last
  FTries  in fs or S.tries'  = S.tries
  FRto    in fs or S.rto'    = S.rto
  FGen    in fs or S.gen'    = S.gen
  FArmed  in fs or S.armed'  = S.armed
}
enum Field { FStatus, FAcked, FLast, FTries, FRto, FGen, FArmed }

-- PQT-DOM-024: SET_TIMER carries a generation one greater than the last.
pred setTimer {
  S.gen' = add[S.gen, 1]
  S.armed' = S.gen'
}

------------------------------------------------------------------------
-- Events

-- PQT-DOM-020: the sender sends block n + 1 only after ACK n.
pred send {
  S.status = Ready
  S.status' = Waiting
  S.last' = add[S.acked, 1]
  S.tries' = 0
  setTimer
  keep[FStatus + FLast + FTries + FGen + FArmed]
}

-- An ACK for block n arrives.  The ACK of the block in flight moves the
-- sender on, cancels the timer, and may give a round-trip sample, which
-- sets the timeout anywhere in its bounds (PQT-DOM-023).  Any other ACK,
-- a duplicate among them, changes nothing (PQT-DOM-022).
pred ackArrives[n: Int] {
  (S.status = Waiting and n = S.last) => {
    S.status' = Ready
    S.acked' = n
    no S.armed'
    S.rto' >= RTO_MIN and S.rto' <= RTO_MAX
    keep[FStatus + FAcked + FArmed + FRto]
  } else keep[none]
}

-- PQT-DOM-024: when a timer event is acted on.
pred actsOn[g: Int] {
  Entries => (some S.armed and g = S.armed) else g = S.gen
}

-- A timer event of generation g arrives; any generation already set may
-- arrive late.  When it is acted on, the sender retransmits the last
-- block and backs off, doubling the timeout up to its maximum
-- (PQT-DOM-022, PQT-DOM-023), or, with no retransmissions left, gives up.
pred timerEvent[g: Int] {
  g >= 1 and g <= S.gen
  actsOn[g] => {
    S.tries < RETRANSMIT_MAX => {
      S.tries' = add[S.tries, 1]
      S.rto' = (S.rto > div[RTO_MAX, 2] => RTO_MAX else mul[S.rto, 2])
      setTimer
      keep[FTries + FRto + FGen + FArmed]
    } else {
      S.status' = Over
      no S.armed'
      keep[FStatus + FArmed]
    }
  } else keep[none]
}

pred stutter { keep[none] }

fact Behavior {
  init
  always (send or (some n: Int | ackArrives[n]) or (some g: Int | timerEvent[g]) or stutter)
}

-- A step that retransmits: only a retransmission counts up tries.
pred resends { S.tries' = add[S.tries, 1] }

------------------------------------------------------------------------
-- Commands

-- Consistency: the sender retransmits, is acknowledged, and moves on.
run Show_RetransmitThenProgress {
  Entries
  eventually (resends and eventually S.acked = 1)
} for 1 but 5 Int, 1..8 steps expect 1

-- Consistency: the sender gives up.
run Show_GiveUp {
  Entries
  eventually S.status = Over
} for 1 but 5 Int, 1..8 steps expect 1

-- PQT-DOM-020: at most one packet is outstanding, and it is the block
-- after the last one acknowledged.
check Claim_Lockstep {
  Entries => always (S.status = Waiting => S.last = add[S.acked, 1])
} for 1 but 5 Int, 1..10 steps expect 0

-- PQT-DOM-022: a block is retransmitted at most PQT-PAR-06 times.
check Claim_RetransmissionsBounded {
  Entries => always S.tries <= RETRANSMIT_MAX
} for 1 but 5 Int, 1..10 steps expect 0

-- PQT-DOM-023: backing off never takes the timeout past its maximum.
check Claim_TimeoutStaysInBounds {
  Entries => always (S.rto >= RTO_MIN and S.rto <= RTO_MAX)
} for 1 but 5 Int, 1..10 steps expect 0

-- PQT-DOM-024: an armed timer is always the latest one set.
check Claim_ArmedIsLatest {
  Entries => always (some S.armed => S.armed = S.gen)
} for 1 but 5 Int, 1..10 steps expect 0

-- PQT-DOM-024: "a stale expiry does nothing", and no generation is acted
-- on twice.
check Claim_NoGenerationActedOnTwice {
  Entries => always all g: Int |
    (timerEvent[g] and actsOn[g]) => after always not (timerEvent[g] and actsOn[g])
} for 1 but 5 Int, 1..10 steps expect 0

-- PQT-DOM-022, PQT-DOM-024: the sender never retransmits a block that has
-- been acknowledged.
check Claim_NeverResendsAnAcknowledgedBlock {
  Entries => always (resends => S.last > S.acked)
} for 1 but 5 Int, 1..10 steps expect 0

-- Drop "only if a timer is armed" from PQT-DOM-024.  The timer an ACK
-- cancelled carries the latest generation; when its expiry arrives late,
-- the sender retransmits a block already acknowledged.
check Needed_ArmedClause {
  no Config.clauses => always (resends => S.last > S.acked)
} for 1 but 5 Int, 1..10 steps expect 1
