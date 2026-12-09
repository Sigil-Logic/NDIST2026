//! F4: the per-block integrity layer (06-design.md D-F4-1 .. D-F4-3;
//! PQT-REQ-401 .. 404, 406, 407; pqt_integrity.h).
//!
//! The MAC is `spec_mac`, an uninterpreted function: the specification says
//! nothing about it but that it is a function, which is the ideal MAC of
//! ASSUMPTIONS.md A-01 as the Tamarin model (work/f3/neemask-tamarin) uses
//! it.  An implementation reaches it through `MacProvider`, whose
//! postcondition is the one assumption this module adds: that the provider
//! computes `spec_mac`.  Nothing here assumes anything else about it.

use vstd::prelude::*;
use crate::codec::*;

verus! {

pub const KEY_LEN: usize = 32;

/// The ideal MAC (A-01).
pub uninterp spec fn spec_mac(key: Seq<u8>, msg: Seq<u8>) -> Seq<u8>;

/// pqt_crypto_ops.mac, for F4.  Trusted: an implementation of this trait is
/// assumed to compute `spec_mac`.
pub trait MacProvider {
    fn mac(&self, key: &[u8; 32], msg: &[u8]) -> (r: [u8; 32])
        ensures
            r@ == spec_mac(key@, msg@),
    ;
}

/// The octets an ADATA's tag covers: be16(block) ‖ payload (D-F4-1).
pub open spec fn data_msg(block: u16, payload: Seq<u8>) -> Seq<u8> {
    be16_seq(block) + payload
}

/// The octets an AACK's tag covers: be16(block).
pub open spec fn ack_msg(block: u16) -> Seq<u8> {
    be16_seq(block)
}

/// PQT-REQ-406: compare two tags with no branch on their contents: every
/// octet is examined, and differences are accumulated with OR, whatever
/// position they are at.  Proved equal to equality.  That it also takes
/// constant time is a property of the compiled code, which Verus cannot
/// state; the structure is what makes it so.
pub fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> (r: bool)
    ensures
        r == (a@ == b@),
{
    let mut acc: u8 = 0;
    let mut i = 0;
    while i < 32
        invariant
            0 <= i <= 32,
            (acc == 0) == (forall|k: int| 0 <= k < i ==> a@[k] == b@[k]),
        decreases 32 - i,
    {
        let ai = a[i];
        let bi = b[i];
        let x = ai ^ bi;
        assert((x == 0) == (ai == bi)) by (bit_vector)
            requires
                x == ai ^ bi,
        ;
        assert(((acc | x) == 0) == (acc == 0 && x == 0)) by (bit_vector);
        acc = acc | x;
        i += 1;
    }
    assert(acc == 0 ==> a@ =~= b@);
    acc == 0
}

fn to_tag(v: &Vec<u8>) -> (r: Option<[u8; 32]>)
    ensures
        r matches Some(t) ==> t@ == v@,
        r is None <==> v@.len() != 32,
{
    if v.len() != 32 {
        return None;
    }
    let mut t = [0u8;32];
    let mut i = 0;
    while i < 32
        invariant
            v@.len() == 32,
            0 <= i <= 32,
            forall|k: int| 0 <= k < i ==> t@[k] == v@[k],
        decreases 32 - i,
    {
        t[i] = v[i];
        i += 1;
    }
    assert(t@ =~= v@);
    Some(t)
}

/// pqt_integ_verdict.  `Pass` carries the packet F1 is to see.
pub enum Verdict {
    Pass(Packet),
    Drop,
    Abort,
}

/// One transfer's integrity layer.
pub struct Integ {
    pub data_key: [u8; 32],
    pub ack_key: [u8; 32],
    pub failures: u8,
    pub max: u8,
    /// After ABORT or a wipe, every call but `wipe` is refused.
    pub dead: bool,
}

pub enum IntegError {
    InvalidArgument,
    State,
}

impl Integ {
    pub open spec fn inv(&self) -> bool {
        &&& self.max >= 1
        &&& (!self.dead ==> self.failures < self.max)
        &&& self.failures <= self.max
    }

    /// pqt_integ_init.  The keys are copied; the caller wipes its own.
    pub fn new(data_key: [u8; 32], ack_key: [u8; 32], auth_failure_max: u8) -> (r: Result<
        Integ,
        IntegError,
    >)
        ensures
            r matches Ok(g) ==> g.inv() && !g.dead && g.failures == 0 && g.data_key == data_key
                && g.ack_key == ack_key && g.max == auth_failure_max,
            r is Err <==> auth_failure_max == 0,
    {
        if auth_failure_max == 0 {
            return Err(IntegError::InvalidArgument);
        }
        Ok(Integ { data_key, ack_key, failures: 0, max: auth_failure_max, dead: false })
    }

    /// pqt_integ_wrap: DATA becomes ADATA and ACK becomes AACK, tagged
    /// (PQT-REQ-401, 402); every other packet goes out unchanged.
    pub fn wrap<M: MacProvider>(&self, m: &M, plain: &Packet) -> (r: Result<Packet, IntegError>)
        ensures
            self.dead ==> r is Err,
            !self.dead ==> r is Ok,
            r matches Ok(w) ==> match plain@ {
                SpecPacket::Data { block, payload } => w@ == (SpecPacket::AData {
                    block,
                    payload,
                    tag: spec_mac(self.data_key@, data_msg(block, payload)),
                }),
                SpecPacket::Ack { block } => w@ == (SpecPacket::AAck {
                    block,
                    tag: spec_mac(self.ack_key@, ack_msg(block)),
                }),
                _ => w@ == plain@,
            },
            // No plain DATA or ACK ever leaves a keyed layer.
            r matches Ok(w) ==> !(w@ is Data) && !(w@ is Ack),
    {
        if self.dead {
            return Err(IntegError::State);
        }
        match plain {
            Packet::Data { block, payload } => {
                let mut msg: Vec<u8> = Vec::new();
                push_be16(&mut msg, *block);
                push_all(&mut msg, payload.as_slice());
                assert(msg@ =~= data_msg(*block, payload@));
                let tag = m.mac(&self.data_key, msg.as_slice());
                Ok(
                    Packet::AData {
                        block: *block,
                        payload: copy_bytes(payload.as_slice()),
                        tag: copy_bytes(tag.as_slice()),
                    },
                )
            },
            Packet::Ack { block } => {
                let mut msg: Vec<u8> = Vec::new();
                push_be16(&mut msg, *block);
                assert(msg@ =~= ack_msg(*block));
                let tag = m.mac(&self.ack_key, msg.as_slice());
                Ok(Packet::AAck { block: *block, tag: copy_bytes(tag.as_slice()) })
            },
            Packet::AData { .. } | Packet::AAck { .. } => {
                // Already wrapped: F1 never emits these, but stay total, and
                // keep the promise that nothing untagged-looking leaves.
                Ok(plain.dup())
            },
            _ => Ok(plain.dup()),
        }
    }

    /// One failure: DROP, or ABORT when it brings the count to the limit
    /// (PQT-REQ-404).
    fn fail(&mut self) -> (r: Verdict)
        requires
            old(self).inv(),
            !old(self).dead,
        ensures
            final(self).inv(),
            final(self).failures == old(self).failures + 1,
            final(self).data_key == old(self).data_key,
            final(self).ack_key == old(self).ack_key,
            final(self).max == old(self).max,
            r is Abort <==> final(self).failures == final(self).max,
            r is Abort ==> final(self).dead,
            r is Drop ==> !final(self).dead,
            !(r is Pass),
    {
        self.failures = self.failures + 1;
        if self.failures >= self.max {
            self.dead = true;
            Verdict::Abort
        } else {
            Verdict::Drop
        }
    }

    /// pqt_integ_unwrap: judge a packet from the bound peer (D-F4-2).
    pub fn unwrap<M: MacProvider>(&mut self, m: &M, received: &Packet) -> (r: Result<
        Verdict,
        IntegError,
    >)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            old(self).dead ==> r is Err && *final(self) == *old(self),
            final(self).data_key == old(self).data_key,
            final(self).ack_key == old(self).ack_key,
            final(self).max == old(self).max,
            // PQT-REQ-403: what passes as DATA carried the right tag under
            // the data key; as ACK, under the ACK key.
            r matches Ok(Verdict::Pass(p)) ==> match p@ {
                SpecPacket::Data { block, payload } => received@ == (SpecPacket::AData {
                    block,
                    payload,
                    tag: spec_mac(old(self).data_key@, data_msg(block, payload)),
                }),
                SpecPacket::Ack { block } => received@ == (SpecPacket::AAck {
                    block,
                    tag: spec_mac(old(self).ack_key@, ack_msg(block)),
                }),
                _ => p@ == received@,
            },
            // PQT-REQ-309: a plain DATA or ACK never passes.
            r matches Ok(Verdict::Pass(_)) ==> !(received@ is Data) && !(received@ is Ack),
            // Only a passed packet leaves the count unchanged; every other
            // verdict is one failure, and ABORT is exactly the one that
            // reaches the limit.
            r matches Ok(Verdict::Pass(_)) ==> *final(self) == *old(self),
            r matches Ok(Verdict::Drop) ==> final(self).failures == old(self).failures + 1
                && !final(self).dead,
            r matches Ok(Verdict::Abort) ==> final(self).failures == old(self).failures + 1
                && final(self).failures == final(self).max && final(self).dead,
            // A badly tagged ADATA or AACK, and a plain DATA or ACK, never
            // pass (D-F4-2).
            (received@ is Data || received@ is Ack) && !old(self).dead ==> (r matches Ok(v) && !(
            v is Pass)),
            received@ matches SpecPacket::AData { block, payload, tag } ==> (tag != spec_mac(
                old(self).data_key@,
                data_msg(block, payload),
            ) && !old(self).dead ==> (r matches Ok(v) && !(v is Pass))),
            received@ matches SpecPacket::AAck { block, tag } ==> (tag != spec_mac(
                old(self).ack_key@,
                ack_msg(block),
            ) && !old(self).dead ==> (r matches Ok(v) && !(v is Pass))),
    {
        if self.dead {
            return Err(IntegError::State);
        }
        match received {
            Packet::AData { block, payload, tag } => {
                let mut msg: Vec<u8> = Vec::new();
                push_be16(&mut msg, *block);
                push_all(&mut msg, payload.as_slice());
                assert(msg@ =~= data_msg(*block, payload@));
                let want = m.mac(&self.data_key, msg.as_slice());
                match to_tag(tag) {
                    Some(t) => {
                        if ct_eq(&t, &want) {
                            Ok(
                                Verdict::Pass(
                                    Packet::Data {
                                        block: *block,
                                        payload: copy_bytes(payload.as_slice()),
                                    },
                                ),
                            )
                        } else {
                            Ok(self.fail())
                        }
                    },
                    None => {
                        assert(tag@ != want@);
                        Ok(self.fail())
                    },
                }
            },
            Packet::AAck { block, tag } => {
                let mut msg: Vec<u8> = Vec::new();
                push_be16(&mut msg, *block);
                assert(msg@ =~= ack_msg(*block));
                let want = m.mac(&self.ack_key, msg.as_slice());
                match to_tag(tag) {
                    Some(t) => {
                        if ct_eq(&t, &want) {
                            Ok(Verdict::Pass(Packet::Ack { block: *block }))
                        } else {
                            Ok(self.fail())
                        }
                    },
                    None => {
                        assert(tag@ != want@);
                        Ok(self.fail())
                    },
                }
            },
            // In an authenticated transfer a plain DATA or ACK is a forgery
            // or a downgrade (PQT-REQ-309).
            Packet::Data { .. } | Packet::Ack { .. } => Ok(self.fail()),
            // ERROR, OACK, and anything else pass unchanged (D-F4-3).
            _ => Ok(Verdict::Pass(received.dup())),
        }
    }

    /// pqt_integ_note_malformed: a datagram from the peer that failed to
    /// decode is dropped and counted, never answered.
    pub fn note_malformed(&mut self) -> (r: Result<Verdict, IntegError>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            old(self).dead ==> r is Err && *final(self) == *old(self),
            !old(self).dead ==> (r matches Ok(v) && !(v is Pass)),
            r matches Ok(Verdict::Drop) ==> final(self).failures == old(self).failures + 1
                && !final(self).dead,
            r matches Ok(Verdict::Abort) ==> final(self).failures == old(self).failures + 1
                && final(self).failures == final(self).max && final(self).dead,
            final(self).data_key == old(self).data_key,
            final(self).ack_key == old(self).ack_key,
            final(self).max == old(self).max,
    {
        if self.dead {
            return Err(IntegError::State);
        }
        Ok(self.fail())
    }

    /// pqt_integ_wipe (PQT-REQ-311): the keys are overwritten, and every
    /// later call but another wipe is refused.  That the writes survive the
    /// compiler is the job of the build (or of `zeroize`), not of a proof.
    pub fn wipe(&mut self)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).dead,
            final(self).max == old(self).max,
            final(self).failures == old(self).failures,
            final(self).data_key@ == Seq::new(32, |i: int| 0u8),
            final(self).ack_key@ == Seq::new(32, |i: int| 0u8),
    {
        self.data_key = [0u8;32];
        self.ack_key = [0u8;32];
        self.dead = true;
        assert(self.data_key@ =~= Seq::new(32, |i: int| 0u8));
        assert(self.ack_key@ =~= Seq::new(32, |i: int| 0u8));
    }
}

} // verus!
