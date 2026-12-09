module composition

/*
 * The PQ-TFTP domain model in Alloy, module 5 of 5: composition and
 * judgment.  It formalizes pq-tftp/icd/02-domain.md PQT-DOM-056 to
 * PQT-DOM-065, except PQT-DOM-060, the crypto provider, which pq.als
 * models as the ideal functions the PQ layer uses.
 *
 * These terms name things that 04-product-line.md and 05-architecture.md
 * lay out in tables, so this module transcribes those tables as facts and
 * checks them against the rules the documents state.  A table is a
 * relation, and a rule about a table is a claim Alloy can check.
 *
 * The command kinds are those of transfer.als.
 */

------------------------------------------------------------------------
-- PQT-DOM-056 to PQT-DOM-059: parts, components, the substrate, drivers

abstract sig Part {}                                      -- PQT-DOM-056
one sig F1, F2, F3, F4, F5, F6 extends Part {}

-- PQT-DOM-058: "the crypto provider, the drivers, and storage".
abstract sig SubstrateElement {}
one sig CryptoProvider, Drivers, Storage extends SubstrateElement {}

-- PQT-DOM-057: a unit of the architecture, realizing a part or the
-- substrate.  The twelve of 05-architecture.md.
abstract sig Component { realizes: one Part + SubstrateElement }
one sig AC01, AC02, AC03, AC04, AC05, AC06, AC07, AC08, AC09, AC10, AC11, AC12
  extends Component {}

fact ArchitectureTable {                                  -- 05-architecture.md, Components
  AC01.realizes = F1 and AC02.realizes = F1 and AC03.realizes = F1
  AC04.realizes = F2
  AC05.realizes = F3 and AC06.realizes = F3
  AC07.realizes = F4
  AC08.realizes = F5
  AC09.realizes = F6 and AC10.realizes = F6
  AC11.realizes = CryptoProvider
  AC12.realizes = Drivers
}

-- PQT-DOM-059: the driver owns the sockets, the clock, the timers,
-- storage, and the random number generator.
abstract sig Resource {}
one sig Sockets, Clock, Timers, StorageResource, RNG extends Resource {}
one sig Owner { owns: Drivers -> Resource } { owns = Drivers -> Resource }

------------------------------------------------------------------------
-- PQT-DOM-061, PQT-DOM-062: steps and traces

sig Event {}
sig Action {}
sig Step {                                                -- PQT-DOM-061
  part:    one Part,
  event:   one Event,                                     -- one event in
  actions: seq Action                                     -- an ordered list out
}

abstract sig TraceVerdict {}
one sig TraceAccept, TraceReject extends TraceVerdict {}
sig Criterion {}                                          -- a PQT-SC-nnn.k
sig Trace {                                               -- PQT-DOM-062
  part:      one Part,
  stepList:  seq Step,
  verdict:   one TraceVerdict,
  witnesses: some Criterion
}
fact OnePartPerTrace {                                    -- "one run of one part"
  all t: Trace | t.stepList.elems.part = t.part
}

------------------------------------------------------------------------
-- PQT-DOM-063 to PQT-DOM-065: features, build parameters, profiles

abstract sig Role {}
one sig Device, Server extends Role {}

-- PQT-DOM-064, 04-product-line.md Features.  A feature the v0.1 C API
-- realizes has a bit; its value in the features word is 2^bit.
abstract sig Feature { bitValue: lone Int }
one sig Core, BlockSize, TransferSize, TimeoutOption, PQ, PQRequired,
        RefuseWhenFull, Write, UpdateAgent, Netascii, WindowSize extends Feature {}

fact FeatureBits {
  no Core.bitValue and no Netascii.bitValue and no WindowSize.bitValue
  BlockSize.bitValue = 1        -- bit 0
  TransferSize.bitValue = 2     -- bit 1
  TimeoutOption.bitValue = 4    -- bit 2
  PQ.bitValue = 8               -- bit 3
  PQRequired.bitValue = 16      -- bit 4
  Write.bitValue = 32           -- bit 5
  UpdateAgent.bitValue = 64     -- bit 6
  RefuseWhenFull.bitValue = 128 -- bit 7
}

-- PQT-DOM-063, 04-product-line.md Build parameters: each is fixed when a
-- build is made, and governs in a build that selects its feature.
abstract sig Parameter { feature: one Feature }
one sig PAR01, PAR02, PAR03, PAR04, PAR05, PAR06, PAR07, PAR08 extends Parameter {}
fact ParameterFeatures {
  PAR01.feature = BlockSize and PAR02.feature = TimeoutOption and PAR03.feature = Core
  PAR04.feature = WindowSize and PAR05.feature = Core and PAR06.feature = Core
  PAR07.feature = PQ and PAR08.feature = PQ
}

-- What a build composes.  Which parts depend on the role as well as the
-- features (04-product-line.md, "Role is not a feature").
abstract sig Piece {}
one sig F1Initiator, F1Responder, F2Codec, F3Initiator, F3Responder,
        F4Integrity, F5Acceptance, F6Agent, Crypto extends Piece {}

sig Build {
  role:      one Role,
  features:  set Feature,
  pieces:    set Piece,
  governing: set Parameter
}

-- 04-product-line.md, Constraints 1 to 4 and 6.  Constraint 5 concerns
-- WindowSize, which constraint 4 already excludes in v0.1.
pred validBuild[b: Build] {
  Core in b.features
  PQRequired in b.features => PQ in b.features
  UpdateAgent in b.features => PQ in b.features
  no (Netascii + WindowSize) & b.features
  RefuseWhenFull in b.features => PQ in b.features
}

-- 04-product-line.md, "Role is not a feature": the parts a build of a
-- role and features composes.
fun composes[r: Role, fs: set Feature]: set Piece {
  F2Codec
  + (r = Device => F1Initiator else F1Responder)
  + (PQ in fs => F4Integrity + Crypto + (r = Device => F3Initiator else F3Responder) else none)
  + ((r = Device and UpdateAgent in fs) => F5Acceptance + F6Agent else none)
}

-- The features word a build reports.
fun word[b: Build]: Int { sum f: b.features | f.bitValue }

-- PQT-DOM-065: the four profiles, as 04-product-line.md's Profiles
-- section states them: Selects, the features word, Role and parts, and
-- the parameters Binds calls governing.
one sig PRF1, PRF2, PRF3, PRF4 extends Build {}
fact ProfileTable {
  PRF1.role = Device and PRF2.role = Device and PRF3.role = Server and PRF4.role = Server
  PRF1.features = Core + BlockSize + TransferSize
  PRF2.features = Core + BlockSize + TransferSize + PQ + PQRequired + UpdateAgent
  PRF3.features = Core + BlockSize + TransferSize
  PRF4.features = Core + BlockSize + TransferSize + PQ
  PRF1.pieces = F1Initiator + F2Codec
  PRF2.pieces = F1Initiator + F2Codec + F3Initiator + F4Integrity + F5Acceptance + F6Agent + Crypto
  PRF3.pieces = F1Responder + F2Codec
  PRF4.pieces = F1Responder + F2Codec + F3Responder + F4Integrity + Crypto
  PRF1.governing = PAR01 + PAR03 + PAR05 + PAR06
  PRF2.governing = PAR01 + PAR03 + PAR05 + PAR06 + PAR07
  PRF3.governing = PAR01 + PAR03 + PAR05 + PAR06
  PRF4.governing = PAR01 + PAR03 + PAR05 + PAR06 + PAR07 + PAR08
}

-- 04-product-line.md, How the profiles meet.
abstract sig Meeting {}
one sig BaseTransfer, RefusedWithError2, NoTransfer, Authenticated extends Meeting {}

-- The rule the table follows: a device that requires PQ gets nothing from
-- a server without it (06-design.md D-F1-5, D-F3-1); two PQ builds
-- authenticate; a base device is refused a protected file (PQT-DOM-040).
fun meet[d, s: Build, protectedFile: Int]: Meeting {
  (PQRequired in d.features and PQ not in s.features) => NoTransfer
  else (PQ in d.features and PQ in s.features) => Authenticated
  else (PQ in s.features and protectedFile = 1) => RefusedWithError2
  else BaseTransfer
}

------------------------------------------------------------------------
-- Commands

-- A valid build no profile selects: a PQ server that refuses new
-- sessions at a full table.
run Show_AnotherValidBuild {
  some b: Build - (PRF1 + PRF2 + PRF3 + PRF4) |
    validBuild[b] and b.role = Server and RefuseWhenFull in b.features
} for 5 but 9 Int, 0 Step, 0 Trace expect 1

-- PQT-DOM-062: a trace is one part's run.
run Show_Trace {
  some t: Trace | #t.stepList = 2
} for 3 but 9 Int expect 1

-- PQT-DOM-057: every part is realized by at least one component.
check Claim_EveryPartIsRealized {
  all p: Part | some realizes.p
} for 4 but 9 Int expect 0

-- PQT-DOM-057 with PQT-DOM-058: "the substrate by the rest".  Storage, which
-- PQT-DOM-058 counts in the substrate, is no component of
-- 05-architecture.md; PQT-DOM-059 makes it something the driver owns.
check Finding_EverySubstrateElementIsAComponent {
  all e: SubstrateElement | some realizes.e
} for 4 but 9 Int expect 1

-- PQT-DOM-065: every profile is a valid build.
check Claim_ProfilesAreValidBuilds {
  all p: PRF1 + PRF2 + PRF3 + PRF4 | validBuild[p]
} for 4 but 9 Int expect 0

-- PQT-DOM-064: the features words the profiles report, 0x03, 0x5B, 0x03,
-- and 0x0B, are the sums of their features' bits.
check Claim_FeatureWords {
  word[PRF1] = 3 and word[PRF2] = 91 and word[PRF3] = 3 and word[PRF4] = 11
} for 4 but 9 Int expect 0

-- "Role is not a feature": two profiles report the same word and compose
-- different parts.
check Claim_RoleIsNotAFeature {
  word[PRF1] = word[PRF3] and PRF1.pieces != PRF3.pieces
} for 4 but 9 Int expect 0

-- Each profile's Role and parts is what its role and features compose,
-- and only a device composes F5 and F6.
check Claim_PartsFollowRoleAndFeatures {
  all p: PRF1 + PRF2 + PRF3 + PRF4 | p.pieces = composes[p.role, p.features]
  all b: Build | validBuild[b] and b.role = Server =>
    no composes[b.role, b.features] & (F5Acceptance + F6Agent)
} for 4 but 9 Int expect 0

-- PQT-DOM-063 and the legend of 04-product-line.md's build-parameter
-- table: a value "governs nothing in that build, because its feature is
-- not selected".  PQT-PRF-2 selects PQ, the feature of PQT-PAR-08, and its
-- Binds line says PQT-PAR-08 governs nothing, "because a device holds no
-- session table".  The legend's rule omits the role.
check Finding_GoverningIsByFeature {
  all p: PRF1 + PRF2 + PRF3 + PRF4 |
    p.governing = { x: Parameter - PAR04 | x.feature in p.features }
} for 4 but 9 Int expect 1

-- 04-product-line.md, How the profiles meet: the four cells follow from
-- the features.
check Claim_ProfilesMeetAsTheTableSays {
  meet[PRF1, PRF3, 0] = BaseTransfer and meet[PRF1, PRF3, 1] = BaseTransfer
  meet[PRF1, PRF4, 0] = BaseTransfer and meet[PRF1, PRF4, 1] = RefusedWithError2
  meet[PRF2, PRF3, 0] = NoTransfer
  meet[PRF2, PRF4, 0] = Authenticated and meet[PRF2, PRF4, 1] = Authenticated
} for 4 but 9 Int expect 0
