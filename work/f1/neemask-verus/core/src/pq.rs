//! F1 composed with F4: one authenticated transfer at one endpoint, as the
//! driver loop of 07-c-api.md §8 composes them, and as the corpus's
//! `pq_endpoint` subject drives them.
//!
//! F4 is keyed when F1 emits NEGOTIATED with `pq` (initiator), or at start
//! when the request decision agreed `pq` (responder).  From then on every
//! datagram from the bound peer goes through F4 before F1 sees it, every
//! packet F1 sends goes through F4's wrap, and F4's keys are wiped at the
//! transfer's DONE.  F1 itself never sees the PQ layer: that is what lets one
//! verified machine serve both protocols (PQT-REQ-405).

use vstd::prelude::*;
use crate::codec::*;
use crate::integrity::*;
use crate::machine::*;
use crate::negotiate::*;

verus! {

/// Where an authenticated transfer's keys come from: F3's
/// pqt_hs_transfer_keys (D-F3-3), or, for a trace, the trace's setup.
/// Returns (data key, ACK key).
pub trait KeySource {
    fn transfer_keys(&self, agreed: &Agreed) -> ([u8; 32], [u8; 32]);
}

pub struct PqEndpoint {
    pub m: Machine,
    pub integ: Option<Integ>,
    pub auth_failure_max: u8,
}

/// F4 is keyed and has neither aborted nor been wiped.
pub open spec fn alive(integ: Option<Integ>) -> bool {
    integ matches Some(g) && !g.dead
}

/// A send a keyed, live F4 never lets out: a plain DATA or ACK.
pub open spec fn plain_send(a: Action) -> bool {
    a matches Action::Send { packet, .. } && (packet@ is Data || packet@ is Ack)
}

/// A packet F4 fails (D-F4-2): a plain DATA or ACK, or an ADATA or AACK
/// whose tag is not the right MAC under the right key.
pub open spec fn fails_f4(g: Integ, p: SpecPacket) -> bool {
    match p {
        SpecPacket::Data { .. } => true,
        SpecPacket::Ack { .. } => true,
        SpecPacket::AData { block, payload, tag } => tag != spec_mac(
            g.data_key@,
            data_msg(block, payload),
        ),
        SpecPacket::AAck { block, tag } => tag != spec_mac(g.ack_key@, ack_msg(block)),
        _ => false,
    }
}

proof fn lemma_no_done_prefix(s: Seq<Action>)
    requires
        no_done(s) || ends_well(s),
    ensures
        s.len() == 0 || no_done(s.drop_last()),
{
    if s.len() > 0 && no_done(s) {
        assert forall|i: int| 0 <= i < s.drop_last().len() implies !(
        #[trigger] s.drop_last()[i] is Done) by {
            assert(s.drop_last()[i] == s[i]);
        }
    }
}

impl PqEndpoint {
    pub open spec fn inv(&self) -> bool {
        &&& self.m.inv()
        &&& self.auth_failure_max >= 1
        &&& (self.integ matches Some(g) ==> g.inv() && g.max == self.auth_failure_max)
        // A live F4 belongs to a transfer past REQ, with a bound peer.
        &&& (alive(self.integ) ==> self.m.bound && !(self.m.state is Req))
    }

    /// Perform F4's half of one step's F1 actions, in order: key at
    /// NEGOTIATED(pq), wrap every SEND while keyed, wipe at DONE.
    fn finish<M: MacProvider, K: KeySource>(
        &mut self,
        mac: &M,
        ks: &K,
        acts: Vec<Action>,
    ) -> (r: Vec<Action>)
        requires
            old(self).inv(),
            acts@.len() == 0 || no_done(acts@.drop_last()),
        ensures
            final(self).inv(),
            final(self).m == old(self).m,
            final(self).auth_failure_max == old(self).auth_failure_max,
            r@.len() == acts@.len(),
            final(self).integ matches Some(g) ==> (old(self).integ matches Some(g0)
                && g.failures == g0.failures) || g.failures == 0,
            old(self).integ matches Some(g0) ==> (final(self).integ matches Some(g)
                && g.failures == g0.failures),
            // PQT-REQ-401, 402: while F4 is live, no plain DATA or ACK
            // leaves.
            alive(old(self).integ) ==> forall|i: int| 0 <= i < r@.len() ==> !plain_send(
                #[trigger] r@[i],
            ),
    {
        let ghost orig = acts@;
        let mut acts = acts;
        let mut out: Vec<Action> = Vec::new();
        while acts.len() > 0
            invariant
                self.inv(),
                self.m == old(self).m,
                self.auth_failure_max == old(self).auth_failure_max,
                out@.len() + acts@.len() == orig.len(),
                acts@ == orig.subrange(out@.len() as int, orig.len() as int),
                orig.len() == 0 || no_done(orig.drop_last()),
                self.integ matches Some(g) ==> (old(self).integ matches Some(g0) && g.failures
                    == g0.failures) || g.failures == 0,
                old(self).integ matches Some(g0) ==> (self.integ matches Some(g) && g.failures
                    == g0.failures),
                alive(old(self).integ) ==> (alive(self.integ) || acts@.len() == 0),
                alive(old(self).integ) ==> forall|i: int| 0 <= i < out@.len() ==> !plain_send(
                    #[trigger] out@[i],
                ),
            decreases acts@.len(),
        {
            let ghost k = out@.len() as int;
            let a = acts.remove(0);
            assert(a == orig[k]);
            let live = match &self.integ {
                Some(g) => !g.dead,
                None => false,
            };
            let a2 = match a {
                Action::Send { dest, packet } => {
                    if live {
                        match &self.integ {
                            Some(g) => match g.wrap(mac, &packet) {
                                Ok(w) => Action::Send { dest, packet: w },
                                Err(_) => Action::Send { dest, packet },
                            },
                            None => Action::Send { dest, packet },
                        }
                    } else {
                        Action::Send { dest, packet }
                    }
                },
                Action::Negotiated { agreed } => {
                    let unkeyed = match &self.integ {
                        None => true,
                        Some(_) => false,
                    };
                    let past_req = match self.m.state {
                        State::Req => false,
                        _ => true,
                    };
                    if agreed.pq && unkeyed && past_req && self.m.bound {
                        let (kd, ka) = ks.transfer_keys(&agreed);
                        if let Ok(g) = Integ::new(kd, ka, self.auth_failure_max) {
                            self.integ = Some(g);
                        }
                    }
                    Action::Negotiated { agreed }
                },
                Action::Done { outcome, error_code } => {
                    // PQT-REQ-311: F4's keys are wiped at DONE, whatever the
                    // outcome.  DONE is the step's last action (D-F1-1), so
                    // no SEND after it goes out unwrapped.
                    assert(k == orig.len() - 1) by {
                        if k < orig.len() - 1 {
                            assert(orig.drop_last()[k] == orig[k]);
                        }
                    }
                    let taken = self.integ.take();
                    if let Some(mut g) = taken {
                        g.wipe();
                        self.integ = Some(g);
                    }
                    Action::Done { outcome, error_code }
                },
                other => other,
            };
            out.push(a2);
        }
        out
    }

    /// Start an authenticated transfer as the initiator.  F4 is keyed later,
    /// at NEGOTIATED.
    pub fn start_initiator(
        cfg: Config,
        build: &Build,
        server: Endpoint,
        request: Packet,
        now_ms: u32,
        auth_failure_max: u8,
    ) -> (r: Result<(PqEndpoint, Vec<Action>), Status>)
        ensures
            r matches Ok((e, a)) ==> e.inv() && e.integ is None,
    {
        if auth_failure_max == 0 {
            return Err(Status::InvalidArgument);
        }
        let (m, acts) = Machine::start_initiator(cfg, build, server, request, now_ms)?;
        Ok((PqEndpoint { m, integ: None, auth_failure_max }, acts))
    }

    /// Start as the responder, after the request decision said PROCEED.  F4
    /// is keyed at once when the decision agreed `pq`.
    pub fn start_responder<M: MacProvider, K: KeySource>(
        mac: &M,
        ks: &K,
        cfg: Config,
        peer: Endpoint,
        agreed: Agreed,
        send_oack: bool,
        now_ms: u32,
        auth_failure_max: u8,
    ) -> (r: Result<(PqEndpoint, Vec<Action>), Status>)
        ensures
            r matches Ok((e, a)) ==> e.inv(),
    {
        if auth_failure_max == 0 {
            return Err(Status::InvalidArgument);
        }
        let (m, acts) = Machine::start_responder(cfg, peer, agreed, send_oack, now_ms)?;
        let mut e = PqEndpoint { m, integ: None, auth_failure_max };
        let past_req = match e.m.state {
            State::Req => false,
            _ => true,
        };
        if agreed.pq && past_req && e.m.bound {
            let (kd, ka) = ks.transfer_keys(&agreed);
            if let Ok(g) = Integ::new(kd, ka, auth_failure_max) {
                e.integ = Some(g);
            }
        }
        proof {
            lemma_no_done_prefix(acts@);
        }
        let acts = e.finish(mac, ks, acts);
        Ok((e, acts))
    }

    /// Step F1, then perform F4's half of its actions.
    fn step_f1<M: MacProvider, K: KeySource>(
        &mut self,
        mac: &M,
        ks: &K,
        ev: Event,
        now_ms: u32,
    ) -> (r: Result<Vec<Action>, Status>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            final(self).auth_failure_max == old(self).auth_failure_max,
            r is Err ==> *final(self) == *old(self),
            old(self).integ matches Some(g0) ==> (final(self).integ matches Some(g)
                && g.failures == g0.failures),
            final(self).integ matches Some(g) ==> (old(self).integ matches Some(g0)
                && g.failures == g0.failures) || g.failures == 0,
            alive(old(self).integ) ==> (r matches Ok(a) ==> forall|i: int|
                0 <= i < a@.len() ==> !plain_send(#[trigger] a@[i])),
    {
        let acts = self.m.step(ev, now_ms)?;
        proof {
            lemma_no_done_prefix(acts@);
        }
        Ok(self.finish(mac, ks, acts))
    }

    /// One event, as the `pq_endpoint` subject drives it.  For PACKET and
    /// MALFORMED, the TID check must already have said PEER or FIRST.
    pub fn step<M: MacProvider, K: KeySource>(
        &mut self,
        mac: &M,
        ks: &K,
        ev: Event,
        now_ms: u32,
    ) -> (r: Result<Vec<Action>, Status>)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            r is Err ==> final(self).m == old(self).m,
            // PQT-SC-403.1: a packet F4 fails, short of the limit, reaches
            // no part of F1: no action, and F1's state, timer included, as
            // it was, so its next action is what it would have been.
            alive(old(self).integ) ==> (ev matches Event::Packet { source, packet } ==> ((same_ep(
                source,
                old(self).m.peer,
            ) && !(old(self).m.state is Ended) && fails_f4(old(self).integ->Some_0, packet@)
                && old(self).integ->Some_0.failures + 1 < old(self).integ->Some_0.max) ==> (
            r matches Ok(a) && a@.len() == 0 && final(self).m == old(self).m))),
            // The same for a malformed datagram (D-F4-2).
            alive(old(self).integ) ==> (ev matches Event::Malformed { source, .. } ==> ((
            same_ep(source, old(self).m.peer) && !(old(self).m.state is Ended)
                && old(self).integ->Some_0.failures + 1 < old(self).integ->Some_0.max) ==> (
            r matches Ok(a) && a@.len() == 0 && final(self).m == old(self).m))),
            // PQT-REQ-401, 402: once keyed, no plain DATA or ACK leaves,
            // short of an ABORT (whose ERROR 2 goes out unwrapped).
            (alive(old(self).integ) && !(final(self).integ matches Some(g) && g.failures
                == g.max)) ==> (r matches Ok(a) ==> forall|i: int|
                0 <= i < a@.len() ==> !plain_send(#[trigger] a@[i])),
    {
        let live = match &self.integ {
            Some(g) => !g.dead,
            None => false,
        };
        if !live {
            return self.step_f1(mac, ks, ev, now_ms);
        }
        match ev {
            Event::Packet { source, packet } => {
                if self.m.is_ended() {
                    return Err(Status::State);
                }
                if !ep_eq(&source, &self.m.peer) {
                    return Err(Status::InvalidArgument);
                }
                let taken = self.integ.take();
                let mut g = match taken {
                    Some(g) => g,
                    None => {
                        return Err(Status::State);
                    },
                };
                let ghost g_before = g;
                let v = g.unwrap(mac, &packet);
                self.integ = Some(g);
                match v {
                    Ok(Verdict::Pass(plain)) => {
                        assert(g == g_before);
                        assert(alive(self.integ));
                        self.step_f1(
                        mac,
                        ks,
                        Event::Packet { source, packet: plain },
                        now_ms,
                    )
                    },
                    Ok(Verdict::Drop) => Ok(Vec::new()),
                    Ok(Verdict::Abort) => self.step_f1(mac, ks, Event::Cancel { code: 2 }, now_ms),
                    Err(_) => Err(Status::State),
                }
            },
            Event::Malformed { source, .. } => {
                if self.m.is_ended() {
                    return Err(Status::State);
                }
                if !ep_eq(&source, &self.m.peer) {
                    return Err(Status::InvalidArgument);
                }
                let taken = self.integ.take();
                let mut g = match taken {
                    Some(g) => g,
                    None => {
                        return Err(Status::State);
                    },
                };
                let v = g.note_malformed();
                self.integ = Some(g);
                match v {
                    Ok(Verdict::Abort) => self.step_f1(mac, ks, Event::Cancel { code: 2 }, now_ms),
                    Ok(_) => Ok(Vec::new()),
                    Err(_) => Err(Status::State),
                }
            },
            other => self.step_f1(mac, ks, other, now_ms),
        }
    }
}

} // verus!
