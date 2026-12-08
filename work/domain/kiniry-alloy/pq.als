module pq

/*
 * The PQ-TFTP domain model in Alloy, module 3 of 5: the PQ layer.
 * It formalizes pq-tftp/icd/02-domain.md PQT-DOM-027 to PQT-DOM-040, and
 * the crypto provider of PQT-DOM-060 in the form this layer uses it.
 * It opens transfer.als, whose transfers it authenticates.
 *
 * Ideal functions.  PQT-DOM-060 treats the crypto provider as ideal, and
 * so does this model.  Every derived value is a function of its inputs
 * (equal inputs, equal outputs), and every hash, key derivation, and MAC
 * is injective (different inputs, different outputs).  Each fact named
 * Ideal_ says both at once, as an "iff" over every pair of atoms that
 * carry the value.  The 8-octet session id is a truncation of a hash, and
 * the model treats it as injective too: that holds up to the chance of a
 * 64-bit collision, which an ideal-function model cannot express.
 *
 * The command kinds are those of transfer.als and progress.als.
 */

open transfer

------------------------------------------------------------------------
-- Values, kept apart by kind so that no check confuses a key with a tag

sig Nonce, Ciphertext, Secret, Hash, Sid, Key, Tag, Spelling {}

fun TABLE_MAX: Int { 2 }   -- PQT-PAR-08, 64 in PQT-PRF-4

------------------------------------------------------------------------
-- PQT-DOM-027: trust anchors

-- Held from before deployment, and changed by no exchange: no field of the
-- model can change them, and no message carries them.
abstract sig TrustAnchor {}
one sig ServerKemKey, VendorKey extends TrustAnchor {}

------------------------------------------------------------------------
-- PQT-DOM-028 to PQT-DOM-033: the handshake

-- One side's computation: the device's from what it drew, the server's
-- from the KEMINIT as it arrived.
sig HView {
  n:       one Nonce,         -- the device's nonce N
  ct:      one Ciphertext,    -- PQT-DOM-028
  ss:      one Secret,        -- PQT-DOM-028, the shared secret
  th:      one Hash,          -- PQT-DOM-030, the transcript hash
  sid:     one Sid,           -- PQT-DOM-032
  ks:      one Key,           -- PQT-DOM-031, the session key
  confirm: one Tag            -- PQT-DOM-033, MAC(Kc, sid)
}

sig Handshake {               -- PQT-DOM-029
  device:   one Device,
  server:   one Server,
  dev:      one HView,        -- what the device drew and computed
  srv:      one HView,        -- what the server received and computed
  reply:    one Tag,          -- the confirm in the KEMREPLY the device received
  replySid: one Sid           -- the sid in that KEMREPLY
}

fact Views {
  (Handshake <: dev) in Handshake lone -> HView
  (Handshake <: srv) in Handshake lone -> HView
  no Handshake.dev & Handshake.srv
  HView in Handshake.(dev + srv)
}

fun devViews: set HView { Handshake.dev }
fun srvViews: set HView { Handshake.srv }

-- PQT-DOM-028: the device encapsulates with fresh randomness; only the
-- server decapsulates; decapsulation is a function of the ciphertext; an
-- altered ciphertext yields an unrelated secret.
fact Ideal_KEM {
  all disj h, g: Handshake | h.dev.ct != g.dev.ct and h.dev.ss != g.dev.ss
  all v, w: srvViews | v.ct = w.ct => v.ss = w.ss
  all v: srvViews, d: devViews | v.ct = d.ct iff v.ss = d.ss
}

-- PQT-DOM-030: th = H("PQT-v1 transcript" || H(pkS) || N || ct).  pkS is
-- the one trust anchor, the same in every view.
fact Ideal_Transcript { all v, w: HView | v.th = w.th iff (v.n = w.n and v.ct = w.ct) }

-- PQT-DOM-032: the sid is the first 8 octets of th.
fact Ideal_Sid { all v, w: HView | v.sid = w.sid iff v.th = w.th }

-- PQT-DOM-031, PQT-DOM-030: the session key is derived from ss and th.
fact Ideal_SessionKey { all v, w: HView | v.ks = w.ks iff (v.ss = w.ss and v.th = w.th) }

-- PQT-DOM-033: confirm = MAC(Kc, sid), with Kc derived from the session key.
fact Ideal_Confirm { all v, w: HView | v.confirm = w.confirm iff (v.ks = w.ks and v.sid = w.sid) }

-- The network.  The KEMREPLY a device receives carries a confirm some
-- server computed, perhaps for another handshake and replayed, or a value
-- nobody computed: no one without a session key can compute a MAC under
-- it.
fact Adversary {
  all h: Handshake | h.reply in srvViews.confirm + (Tag - HView.confirm)
}

-- PQT-DOM-033: the device checks the confirmation before it treats the
-- session as established.
pred established[h: Handshake] { h.reply = h.dev.confirm and h.replySid = h.dev.sid }

------------------------------------------------------------------------
-- PQT-DOM-031: sessions

-- The server's table: the sessions live now, at most PQT-PAR-08 of them.
-- When it is full the server evicts the oldest or refuses the new one;
-- that is a change of state, and the model leaves it to F3.
one sig Table { live: set Handshake } { #live <= TABLE_MAX }

------------------------------------------------------------------------
-- PQT-DOM-034 to PQT-DOM-036: one authenticated transfer

-- One side's inputs to the transfer keys: the request as it sent or
-- received it, the octets it was spelled in, the parameters it agreed, the
-- session id, the transfer nonce, and the session key.
sig XView {
  req:     one Request,
  spelled: one Spelling,      -- what canonical form erases: case, option order
  agreed:  one Agreed,
  sid:     one Sid,
  nonce:   one Nonce,         -- PQT-DOM-034
  ks:      one Key,
  b:       one Hash,          -- PQT-DOM-035, H(B)
  kdata:   one Key,           -- PQT-DOM-036
  kack:    one Key            -- PQT-DOM-036
}

sig AuthTransfer {            -- PQT-DOM-039
  base:    one Transfer,
  session: one Handshake,
  xnonce:  one Nonce,         -- PQT-DOM-034, as the device drew it
  dev:     one XView,         -- the device's side
  srv:     one XView          -- the server's side
}

pred sameMeaning[r, q: Request] {
  r.opcode = q.opcode and r.filename = q.filename and r.mode = q.mode and r.options = q.options
}
pred sameAgreed[a, c: Agreed] { a.accepted = c.accepted and a.blksize = c.blksize }

fact AuthTransfers {
  base in AuthTransfer lone -> Transfer
  (AuthTransfer <: dev) in AuthTransfer lone -> XView
  (AuthTransfer <: srv) in AuthTransfer lone -> XView
  no AuthTransfer.dev & AuthTransfer.srv
  XView in AuthTransfer.(dev + srv)
  all x: AuthTransfer {
    -- PQT-DOM-029: a handshake precedes every authenticated request, and
    -- the device names its own established session.
    established[x.session]
    x.session.device = x.base.initiator
    x.session.server = x.base.responder
    x.session in Table.live
    -- The device's side is what it sent; the server's side shares the
    -- session, and may have received something else.
    x.dev.req = x.base.request and x.dev.agreed = x.base.agreed
    x.dev.nonce = x.xnonce
    x.dev.sid = x.session.dev.sid and x.srv.sid = x.session.dev.sid
    x.dev.ks = x.session.dev.ks
    x.srv.ks = x.session.srv.ks
    -- PQT-DOM-039: the agreed parameters accepted pqsid and pqnonce.
    Pqsid + Pqnonce in x.base.agreed.accepted
  }
  -- PQT-DOM-039, with 06-design.md D-F1-7: the PQ options are accepted
  -- together or not at all.
  all a: Agreed | Pqsid in a.accepted iff Pqnonce in a.accepted
}

-- PQT-DOM-035: B is the request in canonical form followed by the agreed
-- parameters, the session id and transfer nonce included.  Canonical form
-- keeps the request's meaning and drops its spelling.
fact Ideal_Binding {
  all x, y: XView | x.b = y.b iff
    (sameMeaning[x.req, y.req] and sameAgreed[x.agreed, y.agreed]
     and x.sid = y.sid and x.nonce = y.nonce)
}

-- PQT-DOM-036: the data key and the ACK key, derived from the session key
-- and H(B) under different labels.
fact Ideal_TransferKeys {
  all x, y: XView | x.kdata = y.kdata iff (x.ks = y.ks and x.b = y.b)
  all x, y: XView | x.kack  = y.kack  iff (x.ks = y.ks and x.b = y.b)
  no XView.kdata & XView.kack
  no XView.(kdata + kack) & HView.ks
}

-- PQT-DOM-034: the device draws a fresh nonce for each transfer.  The
-- Needed_ check drops it.
abstract sig Clause {}
one sig FreshNonceClause extends Clause {}
one sig Config { clauses: set Clause }
pred Entries { FreshNonceClause in Config.clauses }
fact FreshNonces {
  Entries => all disj x, y: AuthTransfer | x.xnonce != y.xnonce
}

------------------------------------------------------------------------
-- PQT-DOM-040: protected files

sig Protected in File {}

-- Served only over an authenticated transfer, to a request naming a live
-- session.
fact ProtectedFiles {
  all t: Transfer | t.file in Protected => some x: AuthTransfer | x.base = t
}

------------------------------------------------------------------------
-- Commands

run Show_EstablishedHandshake {
  some h: Handshake | established[h]
} for 4 but 5 Int, 6 Key, 6 Nonce expect 1

-- PQT-DOM-031: "One session may carry several transfers."
run Show_OneSessionTwoTransfers {
  Entries
  some disj x, y: AuthTransfer | x.session = y.session
} for 4 but 5 Int, 6 Key, 6 Nonce expect 1

-- PQT-DOM-040: "Protection says how a file is served, not to whom."
run Show_TwoDevicesFetchOneProtectedFile {
  Entries
  some disj x, y: AuthTransfer |
    x.base.file = y.base.file and x.base.file in Protected
    and x.base.initiator != y.base.initiator
} for 4 but 5 Int, 6 Key, 6 Nonce expect 1

-- The tampering the next checks are about can happen: a KEMINIT altered
-- in flight, and a request whose meaning was altered.
run Show_AlteredKeminit {
  some h: Handshake | h.srv.ct != h.dev.ct and h.reply = h.srv.confirm
} for 4 but 5 Int, 6 Key, 6 Nonce expect 1

run Show_AlteredRequest {
  Entries
  some x: AuthTransfer | not sameMeaning[x.dev.req, x.srv.req]
} for 4 but 5 Int, 6 Key, 6 Nonce expect 1

-- PQT-DOM-033: "It is the only thing that authenticates the server."  A
-- device that establishes a session shares its key with a server that
-- decapsulated its ciphertext.
check Claim_ConfirmationAuthenticatesTheServer {
  all h: Handshake | established[h] => some g: Handshake | g.srv.ks = h.dev.ks
} for 4 but 5 Int, 6 Key, 6 Nonce expect 0

-- PQT-DOM-030: "a change to any of the three changes both".  A KEMINIT
-- altered in flight leaves the server with another session id and key, so
-- its confirmation fails.
check Claim_AlteredKeminitFailsConfirmation {
  all h: Handshake |
    ((h.srv.n != h.dev.n or h.srv.ct != h.dev.ct) and h.reply = h.srv.confirm)
      => not established[h]
} for 4 but 5 Int, 6 Key, 6 Nonce expect 0

-- PQT-DOM-035: "if anyone alters the request or the OACK in flight, the
-- two ends derive different keys".  Read literally, of any alteration, it
-- claims too much: a change that canonical form erases, such as the case
-- of the mode or the order of the options, leaves the keys equal.
-- 06-design.md D-F3-3 says so, and says why it needs no protection.
check Finding_EveryAlterationChangesTheKeys {
  Entries => all x: AuthTransfer |
    (not sameMeaning[x.dev.req, x.srv.req] or x.dev.spelled != x.srv.spelled
     or not sameAgreed[x.dev.agreed, x.srv.agreed])
      => x.dev.kdata != x.srv.kdata
} for 4 but 5 Int, 6 Key, 6 Nonce expect 1

-- What the binding does give: if the two ends' requests or agreed
-- parameters differ in meaning, or the nonce was altered, every key
-- differs, so every tag fails.
check Claim_AlteredMeaningChangesTheKeys {
  Entries => all x: AuthTransfer |
    (not sameMeaning[x.dev.req, x.srv.req] or not sameAgreed[x.dev.agreed, x.srv.agreed]
     or x.dev.nonce != x.srv.nonce)
      => (x.dev.kdata != x.srv.kdata and x.dev.kack != x.srv.kack)
} for 4 but 5 Int, 6 Key, 6 Nonce expect 0

-- PQT-DOM-034, PQT-SC-308.2: the transfers of one session have different
-- keys.
check Claim_TransfersOfASessionHaveDistinctKeys {
  Entries => all disj x, y: AuthTransfer |
    x.session = y.session => x.dev.kdata != y.dev.kdata
} for 4 but 5 Int, 6 Key, 6 Nonce expect 0

-- Drop the fresh nonce of PQT-DOM-034: two transfers of one session that
-- send the same request and agree the same parameters share their keys.
check Needed_FreshNonceClause {
  no Config.clauses => all disj x, y: AuthTransfer |
    x.session = y.session => x.dev.kdata != y.dev.kdata
} for 4 but 5 Int, 6 Key, 6 Nonce expect 1

-- PQT-DOM-039 with PQT-DOM-018: an authenticated transfer accepted
-- options, so its first reply is an OACK, which carries no tag
-- (PQT-DOM-018): the binding protects it instead.
check Claim_AuthenticatedTransferBeginsWithOack {
  all x: AuthTransfer | x.base.firstReply in Oack
} for 4 but 5 Int, 6 Key, 6 Nonce expect 0
