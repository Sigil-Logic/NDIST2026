//! F3: the post-quantum handshake (06-design.md D-F3-1 .. D-F3-4;
//! PQT-REQ-302 .. 308, 311; pqt_handshake.h).
//!
//! The KEM, hash and KDF are uninterpreted spec functions, as the MAC is in
//! `integrity.rs`: the ideal primitives of ASSUMPTIONS.md A-01, as the
//! Tamarin model (work/f3/neemask-tamarin) treats them.  `Crypto` is how an
//! implementation reaches them, and its postconditions are the assumption
//! this module adds: that the provider computes them.
//!
//! The device's handshake machine (`Initiator`), the server's session table
//! (`Responder`), the key schedule of D-F3-2, and the transfer keys of
//! D-F3-3 are here.

use vstd::prelude::*;
use crate::codec::*;
use crate::integrity::*;
use crate::machine::*;
use crate::negotiate::*;

verus! {

// ---------------------------------------------------------------------------
// The ideal primitives (A-01) and the provider
// ---------------------------------------------------------------------------

pub uninterp spec fn spec_hash(m: Seq<u8>) -> Seq<u8>;

pub uninterp spec fn spec_kdf(key: Seq<u8>, label: Seq<u8>, ctx: Seq<u8>) -> Seq<u8>;

pub uninterp spec fn spec_kem_ct(pk: Seq<u8>, entropy: Seq<u8>) -> Seq<u8>;

pub uninterp spec fn spec_kem_ss(pk: Seq<u8>, entropy: Seq<u8>) -> Seq<u8>;

pub uninterp spec fn spec_kem_dec(sk: Seq<u8>, ct: Seq<u8>) -> Seq<u8>;

pub const KEM_PK_LEN: usize = 1184;

/// pqt_crypto_ops, for F3.  Trusted: an implementation is assumed to
/// compute the ideal functions above, and the MAC of `MacProvider`.
pub trait Crypto: MacProvider {
    fn hash(&self, m: &[u8]) -> (r: [u8; 32])
        ensures
            r@ == spec_hash(m@),
    ;

    fn kdf(&self, key: &[u8; 32], label: &[u8], ctx: &[u8]) -> (r: [u8; 32])
        ensures
            r@ == spec_kdf(key@, label@, ctx@),
    ;

    fn kem_encaps(&self, pk: &[u8], entropy: &[u8; 32]) -> (r: (Vec<u8>, [u8; 32]))
        requires
            pk@.len() == KEM_PK_LEN,
        ensures
            r.0@ == spec_kem_ct(pk@, entropy@),
            r.0@.len() == KEM_CT_LEN,
            r.1@ == spec_kem_ss(pk@, entropy@),
    ;

    fn kem_decaps(&self, sk: &[u8], ct: &[u8]) -> (r: [u8; 32])
        ensures
            r@ == spec_kem_dec(sk@, ct@),
    ;
}

// ---------------------------------------------------------------------------
// The key schedule (D-F3-2)
// ---------------------------------------------------------------------------

pub open spec fn label_transcript() -> Seq<u8> { seq![80u8, 81, 84, 45, 118, 49, 32, 116, 114, 97, 110, 115, 99, 114, 105, 112, 116] }
pub fn exec_label_transcript() -> (r: Vec<u8>) ensures r@ == label_transcript() {
    let r = vec![80u8, 81, 84, 45, 118, 49, 32, 116, 114, 97, 110, 115, 99, 114, 105, 112, 116];
    assert(r@ =~= label_transcript());
    r
}

pub open spec fn label_session() -> Seq<u8> { seq![80u8, 81, 84, 45, 118, 49, 32, 115, 101, 115, 115, 105, 111, 110] }
pub fn exec_label_session() -> (r: Vec<u8>) ensures r@ == label_session() {
    let r = vec![80u8, 81, 84, 45, 118, 49, 32, 115, 101, 115, 115, 105, 111, 110];
    assert(r@ =~= label_session());
    r
}

pub open spec fn label_confirm() -> Seq<u8> { seq![80u8, 81, 84, 45, 118, 49, 32, 99, 111, 110, 102, 105, 114, 109] }
pub fn exec_label_confirm() -> (r: Vec<u8>) ensures r@ == label_confirm() {
    let r = vec![80u8, 81, 84, 45, 118, 49, 32, 99, 111, 110, 102, 105, 114, 109];
    assert(r@ =~= label_confirm());
    r
}

pub open spec fn label_transfer() -> Seq<u8> { seq![80u8, 81, 84, 45, 118, 49, 32, 116, 114, 97, 110, 115, 102, 101, 114] }
pub fn exec_label_transfer() -> (r: Vec<u8>) ensures r@ == label_transfer() {
    let r = vec![80u8, 81, 84, 45, 118, 49, 32, 116, 114, 97, 110, 115, 102, 101, 114];
    assert(r@ =~= label_transfer());
    r
}

pub open spec fn label_data() -> Seq<u8> { seq![80u8, 81, 84, 45, 118, 49, 32, 100, 97, 116, 97] }
pub fn exec_label_data() -> (r: Vec<u8>) ensures r@ == label_data() {
    let r = vec![80u8, 81, 84, 45, 118, 49, 32, 100, 97, 116, 97];
    assert(r@ =~= label_data());
    r
}

pub open spec fn label_ack() -> Seq<u8> { seq![80u8, 81, 84, 45, 118, 49, 32, 97, 99, 107] }
pub fn exec_label_ack() -> (r: Vec<u8>) ensures r@ == label_ack() {
    let r = vec![80u8, 81, 84, 45, 118, 49, 32, 97, 99, 107];
    assert(r@ =~= label_ack());
    r
}

pub open spec fn transcript(pk: Seq<u8>, n: Seq<u8>, ct: Seq<u8>) -> Seq<u8> {
    spec_hash(label_transcript() + spec_hash(pk) + n + ct)
}

pub open spec fn session_key(ss: Seq<u8>, th: Seq<u8>) -> Seq<u8> {
    spec_kdf(ss, label_session(), th)
}

pub open spec fn confirm_key(ks: Seq<u8>) -> Seq<u8> {
    spec_kdf(ks, label_confirm(), Seq::empty())
}

/// `th`, `sid = th[0..8)`, `Ks`, and `confirm = MAC(Kc, sid)`, from the
/// server's public key, the device's nonce, the ciphertext, and the shared
/// secret.
pub struct Schedule {
    pub th: [u8; 32],
    pub sid: [u8; 8],
    pub ks: [u8; 32],
    pub kc: [u8; 32],
    pub confirm: [u8; 32],
}

pub open spec fn schedule_ok(s: Schedule, pk: Seq<u8>, n: Seq<u8>, ct: Seq<u8>, ss: Seq<u8>) -> bool {
    &&& s.th@ == transcript(pk, n, ct)
    &&& s.sid@ == s.th@.take(8)
    &&& s.ks@ == session_key(ss, s.th@)
    &&& s.kc@ == confirm_key(s.ks@)
    &&& s.confirm@ == spec_mac(s.kc@, s.sid@)
}

fn take8(a: &[u8; 32]) -> (r: [u8; 8])
    ensures
        r@ == a@.take(8),
{
    let mut r = [0u8;8];
    let mut i = 0;
    while i < 8
        invariant
            0 <= i <= 8,
            forall|k: int| 0 <= k < i ==> r@[k] == a@[k],
        decreases 8 - i,
    {
        r[i] = a[i];
        i += 1;
    }
    assert(r@ =~= a@.take(8));
    r
}

pub fn schedule<C: Crypto>(c: &C, pk: &[u8], n: &[u8], ct: &[u8], ss: &[u8; 32]) -> (r: Schedule)
    ensures
        schedule_ok(r, pk@, n@, ct@, ss@),
{
    let hpk = c.hash(pk);
    let mut m = exec_label_transcript();
    push_all(&mut m, hpk.as_slice());
    push_all(&mut m, n);
    push_all(&mut m, ct);
    assert(m@ =~= label_transcript() + spec_hash(pk@) + n@ + ct@);
    let th = c.hash(m.as_slice());
    let sid = take8(&th);
    let ks = c.kdf(ss, exec_label_session().as_slice(), th.as_slice());
    let empty: Vec<u8> = Vec::new();
    assert(empty@ =~= Seq::<u8>::empty());
    let kc = c.kdf(&ks, exec_label_confirm().as_slice(), empty.as_slice());
    let confirm = c.mac(&kc, sid.as_slice());
    Schedule { th, sid, ks, kc, confirm }
}

// ---------------------------------------------------------------------------
// The keys of one transfer (D-F3-3)
// ---------------------------------------------------------------------------

/// D-F3-3's key chain over a binding B: Kx = KDF(Ks, "PQT-v1 transfer",
/// H(B)), Kdata = KDF(Kx, "PQT-v1 data"), Kack = KDF(Kx, "PQT-v1 ack").
pub open spec fn transfer_chain(ks: Seq<u8>, b: Seq<u8>) -> (Seq<u8>, Seq<u8>) {
    let kx = spec_kdf(ks, label_transfer(), spec_hash(b));
    (spec_kdf(kx, label_data(), Seq::empty()), spec_kdf(kx, label_ack(), Seq::empty()))
}

fn push_lp(out: &mut Vec<u8>, s: &[u8])
    requires
        s@.len() <= 65535,
{
    push_be16(out, s.len() as u16);
    push_all(out, s);
}

fn lower_vec(s: &[u8]) -> (r: Vec<u8>)
    ensures
        r@.len() == s@.len(),
{
    let mut out = Vec::new();
    let mut i = 0;
    while i < s.len()
        invariant
            0 <= i <= s.len(),
            out@.len() == i,
        decreases s.len() - i,
    {
        out.push(exec_lower(s[i]));
        i += 1;
    }
    out
}

/// a < b in byte order (a proper prefix sorts first).
fn bytes_lt(a: &[u8], b: &[u8]) -> bool {
    let mut i = 0;
    while i < a.len() && i < b.len()
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
        i += 1;
    }
    a.len() < b.len()
}

/// The binding B of D-F3-3: the request's meaning, in canonical form, then
/// the agreed record A.  Options are sorted by lower-cased name; values are
/// as sent.  `None` for a packet that is not a request, or a field too long
/// to length-prefix.
#[verifier::loop_isolation(false)]
pub fn binding(request: &Packet, a: &Agreed) -> (r: Option<Vec<u8>>) {
    let (wrq, filename, mode, options) = match request {
        Packet::Req { wrq, filename, mode, options } => (*wrq, filename, mode, options),
        _ => {
            return None;
        },
    };
    if filename.len() > 65535 || mode.len() > 65535 || options.len() > 65535 {
        return None;
    }
    let mut b: Vec<u8> = Vec::new();
    push_be16(&mut b, if wrq { OP_WRQ } else { OP_RRQ });
    push_lp(&mut b, filename.as_slice());
    let lm = lower_vec(mode.as_slice());
    push_lp(&mut b, lm.as_slice());
    push_be16(&mut b, options.len() as u16);
    // Selection by lower-cased name: each round emits the least name not yet
    // emitted.
    let n = options.len();
    let mut used: Vec<bool> = Vec::new();
    let mut i = 0;
    while i < n
        invariant
            0 <= i <= n,
            used@.len() == i,
        decreases n - i,
    {
        used.push(false);
        i += 1;
    }
    let mut round = 0;
    while round < n
        invariant
            n == options@.len(),
            used@.len() == n,
        decreases n - round,
    {
        let mut best: usize = n;
        let mut j = 0;
        while j < n
            invariant
                n == options@.len(),
                used@.len() == n,
                best <= n,
            decreases n - j,
        {
            if !used[j] {
                if best == n {
                    best = j;
                } else {
                    let lj = lower_vec(options[j].name.as_slice());
                    let lb = lower_vec(options[best].name.as_slice());
                    if bytes_lt(lj.as_slice(), lb.as_slice()) {
                        best = j;
                    }
                }
            }
            j += 1;
        }
        if best < n {
            used.set(best, true);
            let name = &options[best].name;
            let value = &options[best].value;
            if name.len() > 65535 || value.len() > 65535 {
                return None;
            }
            let ln = lower_vec(name.as_slice());
            push_lp(&mut b, ln.as_slice());
            push_lp(&mut b, value.as_slice());
        }
        round += 1;
    }
    // A: the agreed record, field by field, without its reserved octets.
    push_be16(&mut b, a.blksize);
    b.push(a.timeout_s);
    b.push(if a.tsize_known { 1 } else { 0 });
    push_be16(&mut b, (a.tsize / 65536) as u16);
    push_be16(&mut b, (a.tsize % 65536) as u16);
    b.push(if a.pq { 1 } else { 0 });
    b.push(a.accepted);
    push_all(&mut b, a.session_id.as_slice());
    push_all(&mut b, a.xfer_nonce.as_slice());
    Some(b)
}

/// The data and ACK keys of one transfer, from the session key and the
/// binding.  Both ends compute the same keys exactly when they computed the
/// same binding (PQT-REQ-308), and the two keys come from one Kx under
/// different labels (D-F4-3).
pub fn transfer_keys<C: Crypto>(c: &C, ks: &[u8; 32], request: &Packet, a: &Agreed) -> (r: Option<
    ([u8; 32], [u8; 32]),
>)
    ensures
        r matches Some((kd, ka)) ==> exists|b: Seq<u8>|
            (kd@, ka@) == transfer_chain(ks@, b),
{
    let b = binding(request, a)?;
    let hb = c.hash(b.as_slice());
    let kx = c.kdf(ks, exec_label_transfer().as_slice(), hb.as_slice());
    let empty: Vec<u8> = Vec::new();
    assert(empty@ =~= Seq::<u8>::empty());
    let kd = c.kdf(&kx, exec_label_data().as_slice(), empty.as_slice());
    let ka = c.kdf(&kx, exec_label_ack().as_slice(), empty.as_slice());
    assert((kd@, ka@) == transfer_chain(ks@, b@));
    Some((kd, ka))
}

// ---------------------------------------------------------------------------
// Actions, and the device's machine (D-F3-1)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum HsAction {
    Send { dest: Endpoint, packet: Packet },
    SetTimer { ms: u32, generation: u32 },
    CancelTimer,
    Established { sid: [u8; 8] },
    Failed { outcome: Outcome, error_code: u16 },
}

#[derive(Clone, Copy, Debug)]
pub struct HsConfig {
    pub retransmit_max: u8,
    pub auth_failure_max: u8,
    pub rto_initial_ms: u32,
    pub rto_max_ms: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HsState {
    Wait,
    Up,
    Down,
}

pub enum HsEvent {
    Packet { source: Endpoint, packet: Packet },
    Malformed { source: Endpoint },
    Timer { generation: u32 },
    Cancel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HsError {
    InvalidArgument,
    State,
}

pub open spec fn terminal_once(a: Seq<HsAction>, ended: bool) -> bool {
    if ended {
        &&& a.len() == 2
        &&& a[0] is CancelTimer
        &&& (a[1] is Established || a[1] is Failed)
    } else {
        forall|i: int| 0 <= i < a.len() ==> !(#[trigger] a[i] is Established) && !(
        a[i] is Failed)
    }
}

pub struct Initiator {
    pub cfg: HsConfig,
    pub state: HsState,
    pub server: Endpoint,
    pub keminit: Packet,
    pub sid: [u8; 8],
    pub ks: [u8; 32],
    pub kc: [u8; 32],
    pub armed: bool,
    pub generation: u32,
    pub rto: u32,
    pub retries: u8,
    pub failures: u8,
    /// The handshake's inputs, for the specification only.
    pub pk: Ghost<Seq<u8>>,
    pub nonce: Ghost<Seq<u8>>,
    pub entropy: Ghost<Seq<u8>>,
}

impl Initiator {
    pub open spec fn ct(&self) -> Seq<u8> {
        spec_kem_ct(self.pk@, self.entropy@)
    }

    pub open spec fn th(&self) -> Seq<u8> {
        transcript(self.pk@, self.nonce@, self.ct())
    }

    /// The machine holds exactly what D-F3-2 derives from its inputs.
    pub open spec fn inv(&self) -> bool {
        &&& 1 <= self.cfg.rto_initial_ms <= self.cfg.rto_max_ms
        &&& self.cfg.rto_initial_ms <= self.rto <= self.cfg.rto_max_ms
        &&& self.retries <= self.cfg.retransmit_max
        &&& self.cfg.auth_failure_max >= 1
        &&& self.failures < self.cfg.auth_failure_max
        &&& self.keminit@ == (SpecPacket::KemInit {
            version: 1,
            suite: 1,
            nonce: self.nonce@,
            ct: self.ct(),
        })
        &&& self.sid@ == self.th().take(8)
        &&& self.ks@ == session_key(spec_kem_ss(self.pk@, self.entropy@), self.th())
        &&& self.kc@ == confirm_key(self.ks@)
    }

    /// pqt_hs_start: SEND(KEMINIT), SET_TIMER.
    pub fn start<C: Crypto>(
        c: &C,
        cfg: HsConfig,
        server_pk: &[u8],
        server: Endpoint,
        entropy: &[u8; 32],
        nonce: &[u8; 32],
    ) -> (r: Result<(Initiator, Vec<HsAction>), HsError>)
        ensures
            r matches Ok((m, a)) ==> m.inv() && m.state == HsState::Wait && m.pk@ == server_pk@
                && m.nonce@ == nonce@ && m.entropy@ == entropy@ && a@.len() == 2 && (a@[0] matches HsAction::Send {
                dest,
                packet,
            } && dest == server && packet@ == m.keminit@) && a@[1] is SetTimer,
    {
        if !(1 <= cfg.rto_initial_ms && cfg.rto_initial_ms <= cfg.rto_max_ms) || cfg.auth_failure_max
            == 0 || server_pk.len() != KEM_PK_LEN {
            return Err(HsError::InvalidArgument);
        }
        let (ct, ss) = c.kem_encaps(server_pk, entropy);
        let s = schedule(c, server_pk, nonce.as_slice(), ct.as_slice(), &ss);
        let keminit = Packet::KemInit {
            version: 1,
            suite: 1,
            nonce: copy_bytes(nonce.as_slice()),
            ct,
        };
        let m = Initiator {
            cfg,
            state: HsState::Wait,
            server,
            keminit,
            sid: s.sid,
            ks: s.ks,
            kc: s.kc,
            armed: true,
            generation: 1,
            rto: cfg.rto_initial_ms,
            retries: 0,
            failures: 0,
            pk: Ghost(server_pk@),
            nonce: Ghost(nonce@),
            entropy: Ghost(entropy@),
        };
        let mut acts = Vec::new();
        acts.push(HsAction::Send { dest: server, packet: m.keminit.dup() });
        acts.push(HsAction::SetTimer { ms: cfg.rto_initial_ms, generation: 1 });
        Ok((m, acts))
    }

    fn end(&mut self, acts: &mut Vec<HsAction>, last: HsAction)
        requires
            old(acts)@.len() == 0,
            last is Established || last is Failed,
        ensures
            final(acts)@ == seq![HsAction::CancelTimer, last],
            final(self).state != HsState::Wait,
            final(self).state == (if last is Established {
                HsState::Up
            } else {
                HsState::Down
            }),
            *final(self) == (Initiator {
                state: final(self).state,
                armed: false,
                ..*old(self)
            }),
    {
        self.armed = false;
        self.state = if let HsAction::Established { .. } = last {
            HsState::Up
        } else {
            HsState::Down
        };
        acts.push(HsAction::CancelTimer);
        acts.push(last);
        assert(acts@ =~= seq![HsAction::CancelTimer, last]);
    }

    /// pqt_hs_step (D-F3-1).
    #[verifier::loop_isolation(false)]
    pub fn step<C: Crypto>(&mut self, c: &C, ev: HsEvent) -> (r: Result<Vec<HsAction>, HsError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            old(self).state != HsState::Wait ==> r == Err::<Vec<HsAction>, HsError>(HsError::State),
            r is Err ==> *final(self) == *old(self),
            final(self).pk == old(self).pk,
            final(self).sid == old(self).sid,
            final(self).ks == old(self).ks,
            r matches Ok(a) ==> a@.len() <= 3 && terminal_once(a@, final(self).state != HsState::Wait),
            // PQT-REQ-304: the device goes UP only on a KEMREPLY from the
            // server's endpoint carrying its own session id and the confirm
            // tag MAC(Kc, sid) that only the holder of the server's key can
            // compute.
            final(self).state == HsState::Up && old(self).state == HsState::Wait ==> (
            ev matches HsEvent::Packet { source, packet } && same_ep(source, old(self).server)
                && packet@ == (SpecPacket::KemReply {
                version: 1,
                suite: 1,
                sid: old(self).sid@,
                confirm: spec_mac(old(self).kc@, old(self).sid@),
            })),
            // PQT-SC-306.1: whatever it sends is the KEMINIT, octet for
            // octet, to the server.
            r matches Ok(a) ==> forall|i: int|
                0 <= i < a@.len() ==> (#[trigger] a@[i] matches HsAction::Send { dest, packet }
                    ==> dest == old(self).server && packet@ == old(self).keminit@),
            // D-F3-1: packets from any endpoint but the server's change
            // nothing.
            ev matches HsEvent::Packet { source, .. } ==> (!same_ep(source, old(self).server)
                && old(self).state == HsState::Wait ==> (r matches Ok(a) && a@.len() == 0
                && *final(self) == *old(self))),
    {
        match self.state {
            HsState::Wait => {},
            _ => {
                return Err(HsError::State);
            },
        }
        let mut acts: Vec<HsAction> = Vec::new();
        match ev {
            HsEvent::Packet { source, packet } => {
                if !ep_eq(&source, &self.server) {
                    return Ok(acts);
                }
                match packet {
                    Packet::KemReply { version, suite, sid, confirm } => {
                        let mut good = version == 1 && suite == 1 && sid.len() == 8;
                        if good {
                            let mut k = 0;
                            while k < 8
                                invariant
                                    0 <= k <= 8,
                                    sid@.len() == 8,
                                    good == (forall|q: int| 0 <= q < k ==> sid@[q] == self.sid@[q]),
                                decreases 8 - k,
                            {
                                good = good && sid[k] == self.sid[k];
                                k += 1;
                            }
                            assert(good ==> sid@ =~= self.sid@);
                        }
                        let want = c.mac(&self.kc, self.sid.as_slice());
                        let tag_ok = if confirm.len() == 32 {
                            let mut t = [0u8;32];
                            let mut k = 0;
                            while k < 32
                                invariant
                                    0 <= k <= 32,
                                    confirm@.len() == 32,
                                    forall|q: int| 0 <= q < k ==> t@[q] == confirm@[q],
                                decreases 32 - k,
                            {
                                t[k] = confirm[k];
                                k += 1;
                            }
                            assert(t@ =~= confirm@);
                            ct_eq(&t, &want)
                        } else {
                            false
                        };
                        if good && tag_ok {
                            let sid_out = self.sid;
                            self.end(&mut acts, HsAction::Established { sid: sid_out });
                        } else if self.failures + 1 >= self.cfg.auth_failure_max {
                            self.end(
                                &mut acts,
                                HsAction::Failed { outcome: Outcome::Aborted, error_code: 0 },
                            );
                        } else {
                            self.failures = self.failures + 1;
                        }
                    },
                    Packet::Error { code, .. } => {
                        self.end(
                            &mut acts,
                            HsAction::Failed { outcome: Outcome::Aborted, error_code: code },
                        );
                    },
                    _ => {},
                }
            },
            HsEvent::Malformed { .. } => {},
            HsEvent::Timer { generation } => {
                if self.armed && generation == self.generation {
                    if self.retries < self.cfg.retransmit_max {
                        let doubled: u64 = self.rto as u64 * 2;
                        self.rto = if doubled > self.cfg.rto_max_ms as u64 {
                            self.cfg.rto_max_ms
                        } else {
                            doubled as u32
                        };
                        self.retries = self.retries + 1;
                        self.generation = if self.generation == u32::MAX {
                            1
                        } else {
                            self.generation + 1
                        };
                        acts.push(HsAction::Send { dest: self.server, packet: self.keminit.dup() });
                        acts.push(HsAction::SetTimer { ms: self.rto, generation: self.generation });
                    } else {
                        self.end(
                            &mut acts,
                            HsAction::Failed { outcome: Outcome::Abandoned, error_code: 0 },
                        );
                    }
                }
            },
            HsEvent::Cancel => {
                // The handshake sends no ERROR, whatever the code.
                self.end(&mut acts, HsAction::Failed { outcome: Outcome::Aborted, error_code: 0 });
            },
        }
        Ok(acts)
    }

    /// pqt_hs_transfer_keys: only once UP.
    pub fn transfer_keys<C: Crypto>(&self, c: &C, request: &Packet, a: &Agreed) -> (r: Result<
        ([u8; 32], [u8; 32]),
        HsError,
    >)
        ensures
            self.state != HsState::Up ==> r is Err,
            r matches Ok((kd, ka)) ==> exists|b: Seq<u8>| (kd@, ka@) == transfer_chain(self.ks@, b),
    {
        match self.state {
            HsState::Up => {},
            _ => {
                return Err(HsError::State);
            },
        }
        match transfer_keys(c, &self.ks, request, a) {
            Some(k) => Ok(k),
            None => Err(HsError::InvalidArgument),
        }
    }

    /// pqt_hs_wipe (PQT-REQ-311).
    pub fn wipe(&mut self)
        ensures
            final(self).state == HsState::Down,
            final(self).ks@ == Seq::new(32, |i: int| 0u8),
            final(self).kc@ == Seq::new(32, |i: int| 0u8),
    {
        self.ks = [0u8;32];
        self.kc = [0u8;32];
        self.state = HsState::Down;
        assert(self.ks@ =~= Seq::new(32, |i: int| 0u8));
        assert(self.kc@ =~= Seq::new(32, |i: int| 0u8));
    }
}

// ---------------------------------------------------------------------------
// The server's session table (D-F3-4)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub sid: [u8; 8],
    pub ks: [u8; 32],
    pub created: u32,
}

/// The age of an entry at `now`, modulo 2^32 (A-06).
pub open spec fn age(now: u32, created: u32) -> int {
    if now >= created {
        now - created
    } else {
        now + 0x1_0000_0000 - created
    }
}

pub open spec fn live(e: Entry, now: u32, lifetime: u32) -> bool {
    age(now, e.created) < lifetime
}

fn exec_age(now: u32, created: u32) -> (r: u32)
    ensures
        r == age(now, created),
{
    if now >= created {
        now - created
    } else {
        (now as u64 + 0x1_0000_0000 - created as u64) as u32
    }
}

fn eq8(a: &[u8; 8], b: &[u8; 8]) -> (r: bool)
    ensures
        r == (a@ == b@),
{
    let mut i = 0;
    while i < 8
        invariant
            0 <= i <= 8,
            forall|k: int| 0 <= k < i ==> a@[k] == b@[k],
        decreases 8 - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    true
}

/// The KEMREPLY a server holding `sk` (public key `pk`) gives a KEMINIT
/// with nonce `n` and ciphertext `ct`: a function of those alone, so a
/// retransmitted KEMINIT gets the identical reply (PQT-REQ-305).
pub open spec fn reply_for(sk: Seq<u8>, pk: Seq<u8>, n: Seq<u8>, ct: Seq<u8>) -> SpecPacket {
    let th = transcript(pk, n, ct);
    let sid = th.take(8);
    let ks = session_key(spec_kem_dec(sk, ct), th);
    SpecPacket::KemReply { version: 1, suite: 1, sid, confirm: spec_mac(confirm_key(ks), sid) }
}

#[derive(Clone, Copy, Debug)]
pub struct RespConfig {
    pub table_max: u16,
    pub refuse_when_full: bool,
    pub session_lifetime_ms: u32,
}

pub struct Responder {
    pub cfg: RespConfig,
    pub sk: Vec<u8>,
    pub pk: Vec<u8>,
    pub slots: Vec<Option<Entry>>,
    pub wiped: bool,
}

impl Responder {
    pub open spec fn inv(&self) -> bool {
        &&& self.cfg.table_max >= 1
        &&& 1 <= self.cfg.session_lifetime_ms < 0x8000_0000
        // PQT-REQ-307: the table never holds more than table_max entries.
        &&& self.slots@.len() == self.cfg.table_max
    }

    pub open spec fn has_live(&self, sid: Seq<u8>, now: u32) -> bool {
        exists|i: int|
            0 <= i < self.slots@.len() && (#[trigger] self.slots@[i] matches Some(e) && e.sid@ == sid
                && live(e, now, self.cfg.session_lifetime_ms))
    }

    /// pqt_hs_resp_init.  `refuse_bit` is the build's RefuseWhenFull bit,
    /// which `cfg.refuse_when_full` must equal (PQT-REQ-235).
    pub fn new(cfg: RespConfig, sk: Vec<u8>, pk: Vec<u8>, refuse_bit: bool) -> (r: Result<
        Responder,
        HsError,
    >)
        ensures
            r matches Ok(t) ==> t.inv() && !t.wiped,
    {
        if cfg.table_max < 1 || cfg.session_lifetime_ms < 1 || cfg.session_lifetime_ms
            >= 0x8000_0000 || cfg.refuse_when_full != refuse_bit {
            return Err(HsError::InvalidArgument);
        }
        let mut slots: Vec<Option<Entry>> = Vec::new();
        let mut i: u16 = 0;
        while i < cfg.table_max
            invariant
                0 <= i <= cfg.table_max,
                slots@.len() == i,
            decreases cfg.table_max - i,
        {
            slots.push(None);
            i += 1;
        }
        Ok(Responder { cfg, sk, pk, slots, wiped: false })
    }

    fn live_at(&self, i: usize, now: u32) -> (r: bool)
        requires
            i < self.slots@.len(),
        ensures
            r == (self.slots@[i as int] matches Some(e) && live(e, now, self.cfg.session_lifetime_ms)),
    {
        match self.slots[i] {
            Some(e) => exec_age(now, e.created) < self.cfg.session_lifetime_ms,
            None => false,
        }
    }

    /// pqt_hs_resp_handle (D-F3-4).  `Ok(None)` is a KEMINIT refused at a
    /// full table: nothing stored, nothing sent.
    #[verifier::loop_isolation(false)]
    pub fn handle<C: Crypto>(&mut self, c: &C, now: u32, source: Endpoint, keminit: &Packet) -> (r:
        Result<Option<HsAction>, HsError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            old(self).wiped ==> r is Err,
            r is Err ==> *final(self) == *old(self),
            final(self).sk == old(self).sk && final(self).pk == old(self).pk,
            final(self).cfg == old(self).cfg && final(self).wiped == old(self).wiped,
            // PQT-REQ-305: the reply is a function of the KEMINIT and the
            // server's key pair, addressed to the KEMINIT's source.
            r matches Ok(Some(a)) ==> a is Send,
            keminit@ matches SpecPacket::KemInit { nonce, ct, .. } ==> (r matches Ok(Some(a)) ==> (
            a matches HsAction::Send { dest, packet } ==> (dest == source && packet@ == reply_for(
                old(self).sk@,
                old(self).pk@,
                nonce,
                ct,
            )))),
            // PQT-SC-305.1, 307.2: a KEMINIT whose session is live changes
            // nothing, and in particular does not renew it.
            keminit@ matches SpecPacket::KemInit { nonce, ct, .. } ==> ((r is Ok && old(self).has_live(
                transcript(old(self).pk@, nonce, ct).take(8),
                now,
            )) ==> final(self).slots@ == old(self).slots@),
            // PQT-SC-307.3: a refused KEMINIT changes nothing.
            r matches Ok(None) ==> final(self).slots@ == old(self).slots@ && old(
                self,
            ).cfg.refuse_when_full,
    {
        if self.wiped {
            return Err(HsError::State);
        }
        let (nonce, ct) = match keminit {
            Packet::KemInit { nonce, ct, .. } => (nonce, ct),
            _ => {
                return Err(HsError::InvalidArgument);
            },
        };
        let ss = c.kem_decaps(self.sk.as_slice(), ct.as_slice());
        let s = schedule(c, self.pk.as_slice(), nonce.as_slice(), ct.as_slice(), &ss);
        let reply = HsAction::Send {
            dest: source,
            packet: Packet::KemReply {
                version: 1,
                suite: 1,
                sid: copy_bytes(s.sid.as_slice()),
                confirm: copy_bytes(s.confirm.as_slice()),
            },
        };
        let n = self.slots.len();
        // A live entry with this sid: nothing changes.
        let mut i = 0;
        while i < n
            invariant
                n == self.slots@.len(),
                0 <= i <= n,
                forall|k: int|
                    0 <= k < i ==> !(#[trigger] self.slots@[k] matches Some(e) && e.sid@ == s.sid@
                        && live(e, now, self.cfg.session_lifetime_ms)),
            decreases n - i,
        {
            if let Some(e) = self.slots[i] {
                if eq8(&e.sid, &s.sid) && exec_age(now, e.created) < self.cfg.session_lifetime_ms {
                    return Ok(Some(reply));
                }
            }
            i += 1;
        }
        // Where the new entry goes: the lowest empty or dead slot.
        let mut chosen: usize = n;
        let mut j = 0;
        while j < n
            invariant
                n == self.slots@.len(),
                0 <= j <= n,
                chosen <= n,
            decreases n - j,
        {
            if chosen == n && !self.live_at(j, now) {
                chosen = j;
            }
            j += 1;
        }
        if chosen == n {
            if self.cfg.refuse_when_full {
                return Ok(None);
            }
            // Every slot is live: evict the oldest, the lowest slot winning a
            // tie.
            let mut oldest: usize = 0;
            let mut oldest_age: u32 = 0;
            let mut k = 0;
            while k < n
                invariant
                    n == self.slots@.len(),
                    n >= 1,
                    0 <= k <= n,
                    oldest < n,
                decreases n - k,
            {
                if let Some(e) = self.slots[k] {
                    let a = exec_age(now, e.created);
                    if k == 0 || a > oldest_age {
                        oldest = k;
                        oldest_age = a;
                    }
                }
                k += 1;
            }
            chosen = oldest;
        }
        // Every dead entry with this sid is wiped and its slot emptied.
        let mut w = 0;
        while w < n
            invariant
                n == self.slots@.len(),
                0 <= w <= n,
                self.cfg == old(self).cfg,
            decreases n - w,
        {
            if let Some(e) = self.slots[w] {
                if eq8(&e.sid, &s.sid) {
                    self.slots.set(w, None);
                }
            }
            w += 1;
        }
        self.slots.set(chosen, Some(Entry { sid: s.sid, ks: s.ks, created: now }));
        Ok(Some(reply))
    }

    /// pqt_hs_resp_lookup: is sid a live session at now?
    #[verifier::loop_isolation(false)]
    pub fn lookup(&self, now: u32, sid: &[u8; 8]) -> (r: Result<bool, HsError>)
        requires
            self.inv(),
        ensures
            self.wiped ==> r is Err,
            r matches Ok(b) ==> b == self.has_live(sid@, now),
    {
        if self.wiped {
            return Err(HsError::State);
        }
        let n = self.slots.len();
        let mut i = 0;
        while i < n
            invariant
                n == self.slots@.len(),
                0 <= i <= n,
                forall|k: int|
                    0 <= k < i ==> !(#[trigger] self.slots@[k] matches Some(e) && e.sid@ == sid@
                        && live(e, now, self.cfg.session_lifetime_ms)),
            decreases n - i,
        {
            if let Some(e) = self.slots[i] {
                if eq8(&e.sid, sid) && exec_age(now, e.created) < self.cfg.session_lifetime_ms {
                    return Ok(true);
                }
            }
            i += 1;
        }
        Ok(false)
    }

    /// pqt_hs_resp_transfer_keys: a session that is not live has no keys.
    #[verifier::loop_isolation(false)]
    pub fn transfer_keys<C: Crypto>(
        &self,
        c: &C,
        now: u32,
        sid: &[u8; 8],
        request: &Packet,
        a: &Agreed,
    ) -> (r: Result<([u8; 32], [u8; 32]), HsError>)
        requires
            self.inv(),
        ensures
            r is Ok ==> self.has_live(sid@, now),
    {
        if self.wiped {
            return Err(HsError::State);
        }
        let n = self.slots.len();
        let mut i = 0;
        while i < n
            invariant
                n == self.slots@.len(),
                0 <= i <= n,
            decreases n - i,
        {
            if let Some(e) = self.slots[i] {
                if eq8(&e.sid, sid) && exec_age(now, e.created) < self.cfg.session_lifetime_ms {
                    return match transfer_keys(c, &e.ks, request, a) {
                        Some(k) => Ok(k),
                        None => Err(HsError::InvalidArgument),
                    };
                }
            }
            i += 1;
        }
        Err(HsError::InvalidArgument)
    }

    /// pqt_hs_resp_expire: wipe every entry dead at now; report how many.
    #[verifier::loop_isolation(false)]
    pub fn expire(&mut self, now: u32) -> (r: Result<u16, HsError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).cfg == old(self).cfg,
            // Nothing lookup can see changes: every live entry stays.
            forall|sid: Seq<u8>| final(self).has_live(sid, now) == old(self).has_live(sid, now),
    {
        if self.wiped {
            return Err(HsError::State);
        }
        let n = self.slots.len();
        let mut count: u16 = 0;
        let mut i = 0;
        while i < n
            invariant
                self.inv(),
                self.cfg == old(self).cfg,
                n == self.slots@.len(),
                0 <= i <= n,
                count <= i,
                forall|k: int| 0 <= k < n && (k >= i || (old(self).slots@[k] matches Some(e) && live(e, now, self.cfg.session_lifetime_ms))) ==> self.slots@[k] == old(self).slots@[k],
                forall|k: int| 0 <= k < i && !(old(self).slots@[k] matches Some(e) && live(e, now, self.cfg.session_lifetime_ms)) ==> self.slots@[k] is None,
            decreases n - i,
        {
            if self.slots[i].is_some() && !self.live_at(i, now) {
                self.slots.set(i, None);
                count = count + 1;
            }
            i += 1;
        }
        proof {
            assert forall|sid: Seq<u8>| self.has_live(sid, now) == old(self).has_live(sid, now) by {
                if old(self).has_live(sid, now) {
                    let k = choose|k: int| 0 <= k < old(self).slots@.len() && (#[trigger] old(self).slots@[k] matches Some(e) && e.sid@ == sid && live(e, now, self.cfg.session_lifetime_ms));
                    assert(self.slots@[k] == old(self).slots@[k]);
                }
                if self.has_live(sid, now) {
                    let k = choose|k: int| 0 <= k < self.slots@.len() && (#[trigger] self.slots@[k] matches Some(e) && e.sid@ == sid && live(e, now, self.cfg.session_lifetime_ms));
                    assert(self.slots@[k] == old(self).slots@[k]);
                }
            }
        }
        Ok(count)
    }

    /// pqt_hs_resp_wipe: every session overwritten, at shutdown.
    #[verifier::loop_isolation(false)]
    pub fn wipe(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).wiped,
            forall|k: int| 0 <= k < final(self).slots@.len() ==> final(self).slots@[k] is None,
    {
        let n = self.slots.len();
        let mut i = 0;
        while i < n
            invariant
                self.inv(),
                n == self.slots@.len(),
                0 <= i <= n,
                forall|k: int| 0 <= k < i ==> self.slots@[k] is None,
            decreases n - i,
        {
            self.slots.set(i, None);
            i += 1;
        }
        self.wiped = true;
    }
}

} // verus!
