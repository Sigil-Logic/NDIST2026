//! The Cryptol model's properties (work/f4/launchbury-cryptol/F4Props.cry), ported one for one as
//! property tests on the exported C functions.  Each test is named by its SL-CRY identifier.
//! proptest draws states that satisfy the model's invariant `inv` and arbitrary packets, so these
//! are random tests of the same statements the model proves, not proofs.
//!
//! The MAC is the test provider's stand-in.  The model's A001 hypotheses (distinct messages have
//! distinct tags) are stated with `prop_assume!`; the stand-in meets them except with negligible
//! probability.

use crate::abi::*;
use crate::test_provider::{expected_tag, failing_provider, provider};
use crate::*;
use proptest::prelude::*;

// ------------------------------------------------------------------ instances

#[repr(C, align(16))]
struct Mem([u8; 256]);
const _: () = assert!(core::mem::size_of::<Integ>() <= 256);

/// An F4 instance in its own aligned memory.  The memory is held as a raw pointer, as a C caller
/// would hold it: moving a `Box` would invalidate the instance's pointer into it (Miri, Stacked
/// Borrows).
pub(crate) struct Inst {
    mem: *mut Mem,
    pub g: *mut PqtInteg,
}

impl Drop for Inst {
    fn drop(&mut self) {
        // SAFETY: `mem` came from Box::into_raw and is freed once.
        drop(unsafe { Box::from_raw(self.mem) });
    }
}

impl Inst {
    /// pqt_integ_init, returning the status, the instance if one was made, and (only when none
    /// was) the caller's memory afterward.
    pub fn init(ops: &'static PqtCryptoOps, kd: [u8; 32], ka: [u8; 32], m: u8) -> (PqtStatus, Option<Inst>, Box<[u8; 256]>) {
        let mem = Box::into_raw(Box::new(Mem([0xA5; 256])));
        let keys = PqtXferKeys { data_key: kd, ack_key: ka };
        let mut out: *mut PqtInteg = core::ptr::null_mut();
        let st = unsafe { pqt_integ_init(mem as *mut _, 256, ops, &keys, m, &mut out) };
        if out.is_null() {
            // Nothing was written, so every octet still holds the fill pattern and may be read.
            // After a successful init the memory holds an Integ, whose padding is uninitialized:
            // reading it as octets would be undefined behavior (Miri caught this).
            let mem = unsafe { Box::from_raw(mem) };
            (st, None, Box::new(mem.0))
        } else {
            (st, Some(Inst { mem, g: out }), Box::new([0xA5; 256]))
        }
    }

    /// An instance in a given state, as if reached by calls from init.
    pub fn with(ops: &'static PqtCryptoOps, s: &St) -> Inst {
        let mem = Box::into_raw(Box::new(Mem([0; 256])));
        let g = mem as *mut Integ;
        unsafe {
            core::ptr::write(
                g,
                Integ { ops, st: crate::logic::State { kdata: s.kd, kack: s.ka, maxf: s.maxf, fails: s.fails, aborted: s.aborted, wiped: s.wiped }, tag: [0; 32] },
            )
        };
        Inst { mem, g: g as *mut PqtInteg }
    }

    pub fn st(&self) -> St {
        let s = unsafe { &(*(self.g as *const Integ)).st };
        St { kd: s.kdata, ka: s.kack, maxf: s.maxf, fails: s.fails, aborted: s.aborted, wiped: s.wiped }
    }

    pub fn wrap(&self, p: &PqtPacket) -> (PqtStatus, PqtPacket) {
        let mut out = PqtPacket::ZERO;
        let st = unsafe { pqt_integ_wrap(self.g, p, &mut out) };
        (st, out)
    }

    pub fn unwrap(&self, p: &PqtPacket) -> (PqtStatus, PqtIntegVerdict, PqtPacket) {
        let mut out = PqtPacket { opcode: 0xFFFF, ..PqtPacket::ZERO }; // not ZERO, so a write shows
        let mut v: PqtIntegVerdict = 0xFF;
        let st = unsafe { pqt_integ_unwrap(self.g, p, &mut out, &mut v) };
        (st, v, out)
    }

    pub fn malformed(&self) -> (PqtStatus, PqtIntegVerdict) {
        let mut v: PqtIntegVerdict = 0xFF;
        let st = unsafe { pqt_integ_note_malformed(self.g, &mut v) };
        (st, v)
    }

    pub fn wipe(&self) {
        unsafe { pqt_integ_wipe(self.g) }
    }
}

/// The model's State, for comparing before and after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct St {
    pub kd: [u8; 32],
    pub ka: [u8; 32],
    pub maxf: u8,
    pub fails: u8,
    pub aborted: bool,
    pub wiped: bool,
}

impl St {
    fn live(&self) -> bool {
        !self.aborted && !self.wiped
    }
    /// The model's invariant `inv`.
    fn inv(&self) -> bool {
        self.wiped || (self.maxf >= 1 && if self.aborted { self.fails == self.maxf } else { self.fails < self.maxf })
    }
}

fn is_fail(v: PqtIntegVerdict) -> bool {
    v == PQT_INTEG_DROP || v == PQT_INTEG_ABORT
}
fn tagged(op: u16) -> bool {
    op == PQT_OP_ADATA || op == PQT_OP_AACK
}
fn plain(op: u16) -> bool {
    op == PQT_OP_DATA || op == PQT_OP_ACK
}

// ------------------------------------------------------------------ strategies

fn key() -> impl Strategy<Value = [u8; 32]> {
    any::<[u8; 32]>()
}

/// Any state satisfying `inv`: live, aborted, or wiped.
fn state() -> impl Strategy<Value = St> {
    (key(), key(), 1u8..=255, any::<u8>(), 0u8..3).prop_map(|(kd, ka, maxf, f, mode)| match mode {
        0 => St { kd, ka, maxf, fails: f % maxf, aborted: false, wiped: false },
        1 => St { kd, ka, maxf, fails: maxf, aborted: true, wiped: false },
        _ => St { kd: [0; 32], ka: [0; 32], maxf, fails: f % maxf, aborted: false, wiped: true },
    })
}

fn live_state() -> impl Strategy<Value = St> {
    (key(), key(), 1u8..=255, any::<u8>()).prop_map(|(kd, ka, maxf, f)| St { kd, ka, maxf, fails: f % maxf, aborted: false, wiped: false })
}

/// An opcode F4 passes through: neither plain DATA/ACK nor tagged ADATA/AACK.
fn other_opcode() -> impl Strategy<Value = u16> {
    prop_oneof![Just(PQT_OP_RRQ), Just(PQT_OP_WRQ), Just(PQT_OP_ERROR), Just(PQT_OP_OACK), Just(0x4B49u16), Just(0x4B52u16),
        any::<u16>().prop_filter("other", |o| !plain(*o) && !tagged(*o))]
}

/// A packet with the octet buffers its spans point into.
#[derive(Debug)]
pub(crate) struct Pkt {
    pub bufs: Vec<Vec<u8>>, // Vec, not Box: moving a Box would invalidate the spans (Miri)
    pub p: PqtPacket,
}

impl Pkt {
    fn span(&mut self, v: Vec<u8>) -> PqtBytes {
        if v.is_empty() {
            return PqtBytes::EMPTY;
        }
        let b = v;
        let s = PqtBytes { ptr: b.as_ptr(), len: b.len() };
        self.bufs.push(b);
        s
    }
    pub fn payload(&self) -> &[u8] {
        if self.p.payload.len == 0 { &[] } else { unsafe { core::slice::from_raw_parts(self.p.payload.ptr, self.p.payload.len) } }
    }
    /// Give the packet the tag `t`.
    pub fn set_tag(&mut self, t: [u8; 32]) {
        self.p.tag = self.span(t.to_vec());
    }
}

#[derive(Debug, Clone, Copy)]
enum TagKind {
    Absent,
    Random,
    Short,
    Correct,
    /// A correct tag followed by one more octet: not a 32-octet tag, so it must not verify.
    Long,
}

fn opcode() -> impl Strategy<Value = u16> {
    prop_oneof![
        3 => Just(PQT_OP_DATA), 3 => Just(PQT_OP_ACK), 3 => Just(PQT_OP_ADATA), 3 => Just(PQT_OP_AACK),
        1 => Just(PQT_OP_RRQ), 1 => Just(PQT_OP_WRQ), 1 => Just(PQT_OP_ERROR), 1 => Just(PQT_OP_OACK),
        1 => Just(0x4B49u16), 1 => any::<u16>(),
    ]
}

/// An arbitrary packet, as an adversary might send (SL-CRY-A004): any opcode, block, payload,
/// tag, and other fields.  `Correct` tags are filled in by `fix` once the state is known.
fn packet() -> impl Strategy<Value = (Pkt, TagKind)> {
    (
        opcode(),
        any::<u16>(),
        proptest::collection::vec(any::<u8>(), 0..48),
        prop_oneof![Just(TagKind::Absent), Just(TagKind::Random), Just(TagKind::Short), Just(TagKind::Correct), Just(TagKind::Long)],
        any::<[u8; 32]>(),
        any::<u16>(),
        proptest::collection::vec(any::<u8>(), 0..8),
    )
        .prop_map(|(op, block, payload, tk, rtag, ec, msg)| {
            let mut k = Pkt { bufs: vec![], p: PqtPacket::ZERO };
            k.p.opcode = op;
            k.p.block = block;
            k.p.payload = k.span(payload);
            k.p.tag = match tk {
                TagKind::Random => k.span(rtag.to_vec()),
                TagKind::Short => k.span(rtag[..31].to_vec()),
                _ => PqtBytes::EMPTY,
            };
            k.p.error_code = ec;
            k.p.error_message = k.span(msg);
            (k, tk)
        })
}

/// Fill in a `Correct` tag for state `s`.
fn fix(k: &mut Pkt, tk: TagKind, s: &St) {
    if let TagKind::Correct | TagKind::Long = tk {
        let t = match k.p.opcode {
            PQT_OP_ADATA => expected_tag(&s.kd, k.p.block, Some(k.payload())),
            PQT_OP_AACK => expected_tag(&s.ka, k.p.block, None),
            _ => return,
        };
        let mut v = t.to_vec();
        if let TagKind::Long = tk { v.push(0); }
        k.p.tag = k.span(v);
    }
}

fn arb() -> impl Strategy<Value = (St, Pkt)> {
    (state(), packet()).prop_map(|(s, (mut k, tk))| {
        fix(&mut k, tk, &s);
        (s, k)
    })
}

/// A live state and an ADATA or AACK, with a correct tag a quarter of the time.
fn arb_tagged() -> impl Strategy<Value = (St, Pkt)> {
    (live_state(), packet(), prop_oneof![Just(PQT_OP_ADATA), Just(PQT_OP_AACK)]).prop_map(|(s, (mut k, tk), op)| {
        k.p.opcode = op;
        fix(&mut k, tk, &s);
        (s, k)
    })
}

fn arb_live() -> impl Strategy<Value = (St, Pkt)> {
    (live_state(), packet()).prop_map(|(s, (mut k, tk))| {
        fix(&mut k, tk, &s);
        (s, k)
    })
}

/// A plain DATA or ACK with no tag, as F1 emits it (07-c-api §2: unnamed fields are zero).
fn plain_packet() -> impl Strategy<Value = Pkt> {
    (prop_oneof![Just(PQT_OP_DATA), Just(PQT_OP_ACK)], any::<u16>(), proptest::collection::vec(any::<u8>(), 0..48)).prop_map(
        |(op, block, payload)| {
            let mut k = Pkt { bufs: vec![], p: PqtPacket::ZERO };
            k.p.opcode = op;
            k.p.block = block;
            if op == PQT_OP_DATA {
                k.p.payload = k.span(payload);
            }
            k.p
                .error_code = 0;
            k
        },
    )
}

fn tag_of(p: &PqtPacket) -> Option<[u8; 32]> {
    if p.tag.len != 32 {
        return None;
    }
    let mut t = [0u8; 32];
    t.copy_from_slice(unsafe { core::slice::from_raw_parts(p.tag.ptr, 32) });
    Some(t)
}

// ------------------------------------------------------------------ the properties

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, .. ProptestConfig::default() })]

    // SL-CRY-P001  init with auth_failure_max from 1 to PQT-PAR-07: a live instance, no failures,
    // keys copied.
    #[test]
    fn p001_init(kd in key(), ka in key(), m in 1u8..=8) {
        let (st, i, _) = Inst::init(provider(), kd, ka, m);
        prop_assert_eq!(st, PQT_OK);
        let s = i.unwrap().st();
        prop_assert_eq!(s, St { kd, ka, maxf: m, fails: 0, aborted: false, wiped: false });
        prop_assert!(s.inv());
    }

    // SL-CRY-P002  auth_failure_max 0 or above PQT-PAR-07 is refused and holds no keys: nothing is
    // written, so the caller's memory still holds its fill pattern and *out stays null.
    #[test]
    fn p002_init_refused(kd in key(), ka in key(), m in prop_oneof![Just(0u8), 9u8..=255]) {
        let (st, i, mem) = Inst::init(provider(), kd, ka, m);
        prop_assert_eq!(st, PQT_E_INVALID_ARGUMENT);
        prop_assert!(i.is_none());
        prop_assert!(mem.iter().all(|b| *b == 0xA5));
    }

    // SL-CRY-P003  Every call keeps the invariant.
    #[test]
    fn p003_inv((s, k) in arb()) {
        let a = Inst::with(provider(), &s); a.wrap(&k.p); prop_assert!(a.st().inv());
        let b = Inst::with(provider(), &s); b.unwrap(&k.p); prop_assert!(b.st().inv());
        let c = Inst::with(provider(), &s); c.malformed(); prop_assert!(c.st().inv());
        let d = Inst::with(provider(), &s); d.wipe(); prop_assert!(d.st().inv());
    }

    // SL-CRY-P010  PQT-REQ-401: a DATA goes out as ADATA, same block and payload (a view of the
    // input's), tagged MAC(Kdata, be16(block) ‖ payload).
    #[test]
    fn p010_wrap_data(s in live_state(), mut k in plain_packet()) {
        k.p.opcode = PQT_OP_DATA;
        let i = Inst::with(provider(), &s);
        let (st, w) = i.wrap(&k.p);
        prop_assert_eq!(st, PQT_OK);
        prop_assert_eq!(w.opcode, PQT_OP_ADATA);
        prop_assert_eq!(tag_of(&w), Some(expected_tag(&s.kd, k.p.block, Some(k.payload()))));
        prop_assert_eq!(PqtPacket { opcode: PQT_OP_DATA, tag: k.p.tag, ..w }, k.p);
    }

    // SL-CRY-P011  PQT-REQ-402: an ACK goes out as AACK tagged MAC(Kack, be16(block)).
    #[test]
    fn p011_wrap_ack(s in live_state(), mut k in plain_packet()) {
        k.p.opcode = PQT_OP_ACK;
        k.p.payload = PqtBytes::EMPTY;
        let i = Inst::with(provider(), &s);
        let (st, w) = i.wrap(&k.p);
        prop_assert_eq!(st, PQT_OK);
        prop_assert_eq!(w.opcode, PQT_OP_AACK);
        prop_assert_eq!(tag_of(&w), Some(expected_tag(&s.ka, k.p.block, None)));
        prop_assert_eq!(PqtPacket { opcode: PQT_OP_ACK, tag: k.p.tag, ..w }, k.p);
    }

    // SL-CRY-P012  D-F4-1: every other packet goes out unchanged.
    #[test]
    fn p012_wrap_other((s, k) in arb_live()) {
        prop_assume!(!plain(k.p.opcode));
        let (st, w) = Inst::with(provider(), &s).wrap(&k.p);
        prop_assert_eq!(st, PQT_OK);
        prop_assert_eq!(w, k.p);
    }

    // SL-CRY-P013  wrap changes no state.
    #[test]
    fn p013_wrap_state((s, k) in arb()) {
        let i = Inst::with(provider(), &s);
        i.wrap(&k.p);
        prop_assert_eq!(i.st(), s);
    }

    // SL-CRY-P020  PQT-REQ-401, SC-404.1: an ADATA passes exactly when its tag is
    // MAC(Kdata, be16(block) ‖ payload); otherwise the call succeeds and the packet is a failure.
    #[test]
    fn p020_adata_iff((s, k) in arb_tagged()) {
        prop_assume!(k.p.opcode == PQT_OP_ADATA);
        let good = tag_of(&k.p) == Some(expected_tag(&s.kd, k.p.block, Some(k.payload())));
        let (st, v, _) = Inst::with(provider(), &s).unwrap(&k.p);
        prop_assert_eq!(st, PQT_OK);
        if good { prop_assert_eq!(v, PQT_INTEG_PASS) } else { prop_assert!(is_fail(v)) }
    }

    // SL-CRY-P021  PQT-REQ-402, SC-404.1: an AACK passes exactly when its tag is MAC(Kack, be16(block)).
    #[test]
    fn p021_aack_iff((s, k) in arb_tagged()) {
        prop_assume!(k.p.opcode == PQT_OP_AACK);
        let good = tag_of(&k.p) == Some(expected_tag(&s.ka, k.p.block, None));
        let (st, v, _) = Inst::with(provider(), &s).unwrap(&k.p);
        prop_assert_eq!(st, PQT_OK);
        if good { prop_assert_eq!(v, PQT_INTEG_PASS) } else { prop_assert!(is_fail(v)) }
    }

    // SL-CRY-P022  What passes is the DATA or ACK inside: same block and payload (views of the
    // received packet's), the tag excluded (07-c-api §8).
    #[test]
    fn p022_pass_contents((s, k) in arb_tagged()) {
        let (_, v, out) = Inst::with(provider(), &s).unwrap(&k.p);
        if v == PQT_INTEG_PASS {
            let op = if k.p.opcode == PQT_OP_ADATA { PQT_OP_DATA } else { PQT_OP_ACK };
            prop_assert_eq!(out, PqtPacket { opcode: op, tag: PqtBytes::EMPTY, ..k.p });
        }
    }

    // SL-CRY-P023  PQT-REQ-403, 309: a plain DATA or ACK is a failure.
    #[test]
    fn p023_plain_fails(s in live_state(), k in plain_packet()) {
        let (st, v, _) = Inst::with(provider(), &s).unwrap(&k.p);
        prop_assert_eq!(st, PQT_OK);
        prop_assert!(is_fail(v));
    }

    // SL-CRY-P024  PQT-REQ-403: a failure delivers nothing and changes nothing but the count.
    #[test]
    fn p024_failure_silent((s, k) in arb_live()) {
        let i = Inst::with(provider(), &s);
        let (st, v, out) = i.unwrap(&k.p);
        if is_fail(v) {
            prop_assert_eq!(st, PQT_OK);
            prop_assert_eq!(out, PqtPacket::ZERO);
            let a = i.st();
            prop_assert_eq!((a.kd, a.ka, a.maxf, a.wiped), (s.kd, s.ka, s.maxf, false));
        }
        let j = Inst::with(provider(), &s);
        let (st, _) = j.malformed();
        prop_assert_eq!(st, PQT_OK);
        let a = j.st();
        prop_assert_eq!((a.kd, a.ka, a.maxf, a.wiped), (s.kd, s.ka, s.maxf, false));
    }

    // SL-CRY-P025  D-F4-2, D-F4-3: ERROR, OACK, and every other opcode pass unchanged, uncounted.
    #[test]
    fn p025_others_pass((s, mut k) in arb_live(), op in other_opcode()) {
        k.p.opcode = op;
        let i = Inst::with(provider(), &s);
        let (st, v, out) = i.unwrap(&k.p);
        prop_assert_eq!((st, v), (PQT_OK, PQT_INTEG_PASS));
        prop_assert_eq!(out, k.p);
        prop_assert_eq!(i.st(), s);
    }

    // SL-CRY-P026  D-F4-2: a packet that passes changes no state.
    #[test]
    fn p026_pass_keeps_count((s, k) in arb()) {
        let i = Inst::with(provider(), &s);
        let (_, v, _) = i.unwrap(&k.p);
        if v == PQT_INTEG_PASS { prop_assert_eq!(i.st(), s); }
    }

    // SL-CRY-P027  PQT-REQ-405 (F4's share), 07-c-api §8: nothing tagged is passed to F1.
    #[test]
    fn p027_pass_untagged((s, k) in arb()) {
        let (_, v, out) = Inst::with(provider(), &s).unwrap(&k.p);
        if v == PQT_INTEG_PASS { prop_assert!(!tagged(out.opcode)); }
    }

    // SL-CRY-P030  SC-404.1: a failure adds one; it is ABORT exactly when it reaches
    // auth_failure_max, and then the instance is aborted.
    #[test]
    fn p030_count((s, k) in arb_live()) {
        let i = Inst::with(provider(), &s);
        let (_, v, _) = i.unwrap(&k.p);
        let j = Inst::with(provider(), &s);
        let (_, w) = j.malformed();
        for (v, a) in [(v, i.st()), (w, j.st())] {
            if is_fail(v) {
                prop_assert_eq!(a.fails, s.fails + 1);
                prop_assert_eq!(v == PQT_INTEG_ABORT, s.fails + 1 == s.maxf);
                prop_assert_eq!(a.aborted, v == PQT_INTEG_ABORT);
            }
        }
    }

    // SL-CRY-P031  SC-404.1 end to end: from init with m in 1..8 (PQT-PAR-07's ceiling), m
    // failures give DROP m-1 times and then ABORT.
    #[test]
    fn p031_mth_failure(kd in key(), ka in key(), m in 1u8..=8) {
        let (_, i, _) = Inst::init(provider(), kd, ka, m);
        let i = i.unwrap();
        for n in 1..=m {
            let (st, v) = i.malformed();
            prop_assert_eq!(st, PQT_OK);
            prop_assert_eq!(v, if n == m { PQT_INTEG_ABORT } else { PQT_INTEG_DROP });
        }
    }

    // SL-CRY-P032  D-F4-2, 07-c-api §4: a state that is not live refuses every call with E_STATE,
    // delivers nothing, and stays as it was.
    #[test]
    fn p032_not_live_refuses((s, k) in arb()) {
        prop_assume!(!s.live());
        let i = Inst::with(provider(), &s);
        let (a, w) = i.wrap(&k.p);
        let (b, v, out) = i.unwrap(&k.p);
        let (c, u) = i.malformed();
        prop_assert_eq!((a, b, c), (PQT_E_STATE, PQT_E_STATE, PQT_E_STATE));
        prop_assert_eq!((w, out), (PqtPacket::ZERO, PqtPacket::ZERO));
        prop_assert_eq!((v, u), (PQT_INTEG_NONE, PQT_INTEG_NONE));
        prop_assert_eq!(i.st(), s);
    }

    // SL-CRY-P040  PQT-REQ-311: wipe zeroes both keys and the last tag; afterward every call but
    // another wipe is refused and changes nothing; a second wipe changes nothing.
    #[test]
    fn p040_wipe((s, k) in arb()) {
        let i = Inst::with(provider(), &s);
        i.wrap(&k.p);
        i.wipe();
        let w = i.st();
        prop_assert_eq!((w.kd, w.ka, w.wiped), ([0; 32], [0; 32], true));
        prop_assert_eq!(unsafe { (*(i.g as *const Integ)).tag }, [0; 32]);
        prop_assert_eq!(i.wrap(&k.p).0, PQT_E_STATE);
        prop_assert_eq!(i.unwrap(&k.p).0, PQT_E_STATE);
        prop_assert_eq!(i.malformed().0, PQT_E_STATE);
        prop_assert_eq!(i.st(), w);
        i.wipe();
        prop_assert_eq!(i.st(), w);
    }

    // SL-CRY-P050  SC-401.1: an ADATA altered in payload or block, keeping its original tag, is
    // not passed.  Hypothesis A001: the tags of the two messages differ.
    #[test]
    fn p050_altered_dropped(s in live_state(), k in plain_packet(), b2 in any::<u16>(), p2 in proptest::collection::vec(any::<u8>(), 0..48)) {
        let i = Inst::with(provider(), &s);
        let mut d = k.p; d.opcode = PQT_OP_DATA;
        let (_, w) = i.wrap(&d);
        let orig = expected_tag(&s.kd, d.block, Some(k.payload()));
        prop_assume!(expected_tag(&s.kd, b2, Some(&p2)) != orig);       // A001
        let mut alt = Pkt { bufs: vec![], p: w };
        let pay = alt.span(p2.clone());
        alt.p.block = b2; alt.p.payload = pay;
        let t = orig; alt.set_tag(t);
        prop_assert_ne!(i.unwrap(&alt.p).1, PQT_INTEG_PASS);
    }

    // SL-CRY-P051  SC-402.1, D-F4-3: a tag from a real packet of one kind does not verify on the
    // other kind: an AACK carrying any ADATA's tag, an ADATA carrying any AACK's tag.
    // Hypothesis A001 with A003: the tags differ.
    #[test]
    fn p051_key_separation(s in live_state(), k in plain_packet(), b in any::<u16>(), p in proptest::collection::vec(any::<u8>(), 0..48)) {
        let i = Inst::with(provider(), &s);
        let data_tag = expected_tag(&s.kd, b, Some(&p));
        let ack_tag = expected_tag(&s.ka, b, None);
        prop_assume!(data_tag != expected_tag(&s.ka, k.p.block, None));                    // A001, A003
        prop_assume!(ack_tag != expected_tag(&s.kd, k.p.block, Some(k.payload())));       // A001, A003
        let mut x = Pkt { bufs: vec![], p: k.p }; x.p.opcode = PQT_OP_AACK; x.set_tag(data_tag);
        prop_assert_ne!(i.unwrap(&x.p).1, PQT_INTEG_PASS);
        let mut y = Pkt { bufs: vec![], p: k.p }; y.p.opcode = PQT_OP_ADATA; y.set_tag(ack_tag);
        prop_assert_ne!(i.unwrap(&y.p).1, PQT_INTEG_PASS);
    }

    // SL-CRY-P052  PQT-REQ-401, 402, 405 (one packet): unwrap undoes wrap.
    #[test]
    fn p052_round_trip(s in live_state(), k in plain_packet()) {
        let i = Inst::with(provider(), &s);
        let (_, w) = i.wrap(&k.p);
        let (st, v, out) = i.unwrap(&w);
        prop_assert_eq!((st, v), (PQT_OK, PQT_INTEG_PASS));
        prop_assert_eq!(out, k.p);
    }

    // SL-CRY-P053  As P052 between separate sender and receiver instances that share the keys but
    // keep their own counts and limits.
    #[test]
    fn p053_round_trip_two_ends(snd in live_state(), rcv in live_state(), k in plain_packet()) {
        let rcv = St { kd: snd.kd, ka: snd.ka, ..rcv };
        let (a, b) = (Inst::with(provider(), &snd), Inst::with(provider(), &rcv));
        let (_, w) = a.wrap(&k.p);
        let (st, v, out) = b.unwrap(&w);
        prop_assert_eq!((st, v), (PQT_OK, PQT_INTEG_PASS));
        prop_assert_eq!(out, k.p);
    }

    // SL-RS-M002, M004: a provider failure returns E_CRYPTO, delivers nothing, changes nothing.
    #[test]
    fn rs_provider_failure((s, k) in arb_live()) {
        let i = Inst::with(failing_provider(), &s);
        let (a, w) = i.wrap(&k.p);
        if plain(k.p.opcode) { prop_assert_eq!((a, w), (PQT_E_CRYPTO, PqtPacket::ZERO)); }
        prop_assert_eq!(i.st(), s);
        if tagged(k.p.opcode) && k.p.tag.len == 32 {
            let (b, v, out) = i.unwrap(&k.p);
            prop_assert_eq!((b, v, out), (PQT_E_CRYPTO, PQT_INTEG_NONE, PqtPacket::ZERO));
            prop_assert_eq!(i.st(), s);
        }
    }
}

// ------------------------------------------------------------------ reachability (SL-CRY-R001..R003)

#[test]
fn r001_r003_each_verdict_occurs() {
    let (_, i, _) = Inst::init(provider(), [1; 32], [2; 32], 2);
    let i = i.unwrap();
    let mut k = Pkt { bufs: vec![], p: PqtPacket::ZERO };
    k.p.opcode = PQT_OP_ACK;
    k.p.block = 7;
    let (_, w) = i.wrap(&k.p);
    assert_eq!(i.unwrap(&w).1, PQT_INTEG_PASS);
    assert_eq!(i.unwrap(&k.p).1, PQT_INTEG_DROP);
    assert_eq!(i.unwrap(&k.p).1, PQT_INTEG_ABORT);
}

// ------------------------------------------------------------------ the C ABI

#[test]
fn abi_layout_and_null_arguments() {
    if core::mem::size_of::<usize>() == 8 {
        assert_eq!(core::mem::size_of::<PqtPacket>(), 680); // 07-c-api §2, on a 64-bit target
    }
    assert!(pqt_integ_state_size() <= 256 && pqt_integ_state_size().is_multiple_of(PQT_STATE_ALIGN));
    let null = core::ptr::null_mut();
    unsafe {
        assert_eq!(pqt_integ_wrap(null, core::ptr::null(), null as *mut _), PQT_E_INVALID_ARGUMENT);
        assert_eq!(pqt_integ_unwrap(null, core::ptr::null(), null as *mut _, null as *mut _), PQT_E_INVALID_ARGUMENT);
        assert_eq!(pqt_integ_note_malformed(null, null as *mut _), PQT_E_INVALID_ARGUMENT);
        pqt_integ_wipe(null);
        let info = &*pqt_integrity_info();
        assert_eq!(info.params.auth_failure_max, 8);
    }
}
