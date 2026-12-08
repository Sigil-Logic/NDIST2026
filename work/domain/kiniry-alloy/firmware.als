module firmware

/*
 * The PQ-TFTP domain model in Alloy, module 4 of 5: firmware and the device.
 * It formalizes pq-tftp/icd/02-domain.md PQT-DOM-041 to PQT-DOM-055.
 *
 * The device's slots, boot control record, and rollback floor change over
 * time, so this module is temporal, as progress.als is.  One step is one
 * thing the domain names: an image accepted and recorded as pending, an
 * install that fails, a boot, a healthy trial committed.  Power loss and
 * the order of storage writes inside a step are 06-design.md's concern
 * (D-F6-1 to D-F6-3) and F6's, and the model does not split steps to show
 * them.
 *
 * The command kinds are those of transfer.als and progress.als.
 * Numbers are scaled: two trial boots stand for the configured
 * `trial_boots` of PQT-DOM-053, and versions and epochs are small.
 */

------------------------------------------------------------------------
-- Scaled constants

fun TRIAL_BOOTS: Int { 2 }   -- PQT-DOM-053, the configured number of trials

------------------------------------------------------------------------
-- PQT-DOM-041 to PQT-DOM-044, PQT-DOM-046: images and their judgment

sig DeviceClass {}                              -- PQT-DOM-042

-- PQT-DOM-041: what the header claims, once the signature vouches for it.
sig Image {
  class:   one DeviceClass,                     -- PQT-DOM-042
  version: one Int,                             -- PQT-DOM-043
  epoch:   one Int                              -- PQT-DOM-044
} { version >= 0 and epoch >= 0 }

-- PQT-DOM-046: the verdicts, in the order F5 tries them.
abstract sig Verdict {}
one sig Incomplete, TooLarge, Malformed, BadSignature, DigestMismatch,
        WrongDevice, Rollback, NotNewer, Accept extends Verdict {}

-- One judgment: which of the checks of PQT-DOM-046 the image passed, and
-- the verdict.  The inputs are the octets, the trust anchors, the
-- device's state, and whether the transfer completed; each check below is
-- a fact about one of them.
sig Judgment {
  passes:  set Verdict - Accept,  -- the refusals whose condition does not hold
  verdict: one Verdict
}

-- PQT-DOM-046: "the first reason for refusal in the fixed order".
fact FirstRefusal {
  all j: Judgment {
    j.verdict = Incomplete     iff Incomplete not in j.passes
    j.verdict = TooLarge       iff (Incomplete in j.passes and TooLarge not in j.passes)
    j.verdict = Malformed      iff (Incomplete + TooLarge in j.passes and Malformed not in j.passes)
    j.verdict = BadSignature   iff (Incomplete + TooLarge + Malformed in j.passes and BadSignature not in j.passes)
    j.verdict = DigestMismatch iff (Incomplete + TooLarge + Malformed + BadSignature in j.passes
                                    and DigestMismatch not in j.passes)
    j.verdict = WrongDevice    iff (Incomplete + TooLarge + Malformed + BadSignature + DigestMismatch in j.passes
                                    and WrongDevice not in j.passes)
    j.verdict = Rollback       iff (Verdict - Accept - Rollback - NotNewer in j.passes and Rollback not in j.passes)
    j.verdict = NotNewer       iff (Verdict - Accept - NotNewer in j.passes and NotNewer not in j.passes)
    j.verdict = Accept         iff j.passes = Verdict - Accept
  }
}

------------------------------------------------------------------------
-- PQT-DOM-050: the boot control record's two copies

abstract sig Copy {}
one sig Copy0, Copy1 extends Copy {}
sig Record { seqno: one Int } { seqno >= 0 }

-- The copies as stored at one moment: a copy whose check fails holds no
-- valid record.
sig Stored { holds: Copy -> lone Record }

-- PQT-DOM-050: "the valid copy with the greater sequence number is
-- current".
fun currentByEntry[s: Stored]: set Copy {
  { c: s.holds.Record | all d: s.holds.Record - c | s.holds[d].seqno < s.holds[c].seqno }
}

-- 06-design.md D-F6-1: the same, and copy 0 when both are valid with equal
-- sequence numbers.
fun currentByDesign[s: Stored]: set Copy {
  { c: s.holds.Record | all d: s.holds.Record - c |
      s.holds[d].seqno < s.holds[c].seqno or (s.holds[d].seqno = s.holds[c].seqno and c = Copy0) }
}

------------------------------------------------------------------------
-- PQT-DOM-047 to PQT-DOM-055: the device over time

abstract sig Slot {}                            -- PQT-DOM-047
one sig Slot0, Slot1 extends Slot {}

-- The clauses the Needed_ checks drop.  PQT-DOM-044: an image is accepted
-- only at or above the floor.  PQT-DOM-045: the floor is the lowest epoch
-- the device accepts or boots, and the boot half of that is this clause.
abstract sig Clause {}
one sig AcceptEpochClause, BootEpochClause extends Clause {}
one sig Config { clauses: set Clause }
pred Entries { Config.clauses = Clause }

one sig D {
  class:           one DeviceClass,             -- PQT-DOM-042, the device's own
  var image:       Slot -> lone Image,          -- PQT-DOM-047: at most one container a slot
  var valid:       set Slot,                    -- PQT-DOM-050: as the record marks them
  var active:      one Slot,                    -- PQT-DOM-048
  var pending:     lone Slot,                   -- PQT-DOM-049
  var trials:      one Int,                     -- PQT-DOM-053, trials left
  var floor:       one Int,                     -- PQT-DOM-045
  var booted:      lone Slot,                   -- the slot running now; none in recovery
  var runs:        one Int                      -- trial boots of the pending image so far
}

fun other[s: Slot]: Slot { Slot - s }
fun epochOf[s: Slot]: Int { D.image[s].epoch }
fun running: lone Image { D.image[D.booted] }

pred bootable[s: Slot] {                        -- PQT-DOM-052, PQT-DOM-055
  s in D.valid and some D.image[s]
  BootEpochClause in Config.clauses => epochOf[s] >= D.floor
}

pred init {
  D.active = Slot0 and no D.pending and D.trials = 0 and D.runs = 0
  some D.image[Slot0] and D.valid = Slot0
  D.image[Slot0].class = D.class
  D.floor >= 0 and epochOf[Slot0] >= D.floor
  D.booted = Slot0
}

pred keepAll {
  D.image' = D.image and D.valid' = D.valid and D.active' = D.active
  D.pending' = D.pending and D.trials' = D.trials and D.floor' = D.floor
  D.booted' = D.booted and D.runs' = D.runs
}

-- PQT-DOM-051, PQT-DOM-046: the update agent, running the committed image
-- with no trial pending, writes an image to the slot that is not active,
-- and F5 accepts it as read back.  It becomes pending with every trial
-- left.  PQT-DOM-048: the active slot is not written.
pred install[i: Image] {
  D.booted = D.active and no D.pending
  i.class = D.class                                          -- PQT-DOM-042
  i.version > running.version                                -- PQT-DOM-043
  AcceptEpochClause in Config.clauses => i.epoch >= D.floor  -- PQT-DOM-044
  let t = other[D.active] {
    D.image' = D.image ++ t -> i
    D.valid' = D.valid + t
    D.pending' = t
  }
  D.trials' = TRIAL_BOOTS and D.runs' = 0
  D.active' = D.active and D.floor' = D.floor and D.booted' = D.booted
}

-- An install that F5 refuses, or that fails on the way: the slot that is
-- not active ends marked invalid, and nothing else changes.
pred installFails {
  D.booted = D.active and no D.pending
  D.valid' = D.valid - other[D.active]
  D.image' = D.image and D.active' = D.active and D.pending' = D.pending
  D.trials' = D.trials and D.floor' = D.floor and D.booted' = D.booted and D.runs' = D.runs
}

-- PQT-DOM-052, PQT-DOM-053, PQT-DOM-055: boot selection, from the record
-- alone.  A pending slot that is bootable with a trial left is booted, and
-- the trial spent.  A pending slot otherwise is cleared and marked invalid.
-- Then the active slot is booted if it is bootable, and nothing otherwise.
pred boot {
  D.image' = D.image and D.active' = D.active and D.floor' = D.floor
  (some D.pending and bootable[D.pending] and D.trials > 0) => {
    D.booted' = D.pending
    D.trials' = sub[D.trials, 1]
    D.runs' = add[D.runs, 1]
    D.valid' = D.valid and D.pending' = D.pending
  } else {
    no D.pending' and D.trials' = 0 and D.runs' = 0
    D.valid' = D.valid - D.pending
    (D.active in D.valid' and some D.image[D.active]
      and (BootEpochClause in Config.clauses => epochOf[D.active] >= D.floor))
      => D.booted' = D.active else no D.booted'
  }
}

-- PQT-DOM-054: the trial image reports itself healthy and is committed.
-- The pending slot becomes active, the floor rises to its epoch, and the
-- other slot is marked invalid if its epoch is below the new floor.
pred commit {
  some D.pending and D.booted = D.pending
  D.active' = D.pending
  no D.pending' and D.trials' = 0 and D.runs' = 0
  D.floor' = epochOf[D.pending]
  D.valid' = D.valid - { s: D.active | epochOf[s] < D.floor' }
  D.image' = D.image and D.booted' = D.booted
}

fact Behavior {
  init
  always (
    (some i: Image | install[i]) or installFails or boot or commit or keepAll
  )
}

------------------------------------------------------------------------
-- Commands

run Show_UpdateCommitted {
  Entries
  eventually D.active = Slot1
} for 3 but 4 Int, 1..8 steps expect 1

-- PQT-DOM-053: a trial that never reports healthy uses up its trials, and
-- the device returns to the active slot.
run Show_TrialRevertedAfterAllTrials {
  Entries
  eventually (D.runs = TRIAL_BOOTS and eventually (no D.pending and D.booted = D.active
              and D.active = Slot0 and Slot1 not in D.valid))
} for 3 but 4 Int, 1..10 steps expect 1

-- PQT-DOM-046: a verdict is a refusal of the first failing check, or
-- ACCEPT when none fails.
run Show_Rollback {
  some j: Judgment | j.verdict = Rollback
} for 3 but 4 Int, 1 steps expect 1

-- PQT-DOM-046 with 06-design.md D-F5-3: the claims a header makes about
-- the device, the epoch, and the version are judged only after the
-- signature verifies.
check Claim_HeaderClaimsJudgedAfterSignature {
  all j: Judgment | j.verdict in WrongDevice + Rollback + NotNewer + Accept => BadSignature in j.passes
} for 3 but 4 Int, 1 steps expect 0

-- PQT-DOM-050: whenever a copy is valid there is one current record.  Two
-- valid copies with equal sequence numbers have no "greater" one.
check Finding_CurrentRecordIsDefined {
  all s: Stored | some s.holds => one currentByEntry[s]
} for 3 but 4 Int, 1 steps expect 1

check Claim_CurrentRecordIsDefinedByTheDesign {
  all s: Stored | some s.holds => one currentByDesign[s]
} for 3 but 4 Int, 1 steps expect 0

-- PQT-DOM-045: the floor rises on commit and at no other time, so it
-- never falls.
check Claim_FloorNeverFalls {
  Entries => always D.floor' >= D.floor
} for 3 but 4 Int, 1..10 steps expect 0

-- The floor is guarded twice: at acceptance (PQT-DOM-044) and at boot
-- (PQT-DOM-045).  Either alone keeps it from falling.
check Claim_FloorNeedsOnlyOneGuard {
  (one Config.clauses) => always D.floor' >= D.floor
} for 3 but 4 Int, 1..10 steps expect 0

-- Drop both, and committing an image of a lower epoch lowers the floor.
check Needed_AnEpochGuard {
  no Config.clauses => always D.floor' >= D.floor
} for 3 but 4 Int, 1..10 steps expect 1

-- PQT-DOM-048: the active slot is never written, and stays bootable.
-- PQT-DOM-055: so boot selection never has to choose recovery.
check Claim_ActiveSlotStaysBootable {
  Entries => always (D.image'[D.active] = D.image[D.active] and bootable[D.active])
} for 3 but 4 Int, 1..10 steps expect 0

check Claim_NeverRecovery {
  Entries => always some D.booted
} for 3 but 4 Int, 1..10 steps expect 0

-- PQT-DOM-049: the pending slot is never the active one.
check Claim_PendingIsNotActive {
  Entries => always D.pending != D.active
} for 3 but 4 Int, 1..10 steps expect 0

-- PQT-DOM-053: an image is booted on trial at most the configured number
-- of times.
check Claim_TrialsBounded {
  Entries => always D.runs <= TRIAL_BOOTS
} for 3 but 4 Int, 1..10 steps expect 0

-- PQT-DOM-054: after a commit, no valid slot is below the floor.
check Claim_ValidSlotsAtOrAboveFloor {
  Entries => always all s: D.valid | epochOf[s] >= D.floor
} for 3 but 4 Int, 1..10 steps expect 0
