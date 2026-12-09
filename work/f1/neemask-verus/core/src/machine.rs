//! F1: the transfer machine (06-design.md D-F1-1 .. D-F1-3, D-F1-8) and the
//! TID check (PQT-REQ-202).
//!
//! The machine is a function from (state, event) to (state, actions): it
//! reads no clock and touches no socket (PQT-REQ-901).  One machine runs one
//! transfer at one endpoint, in either role and either direction.
//!
//! What Verus proves about every step, beyond the absence of panics and
//! overflow, is stated in `step`'s postconditions and in `post_core`, each
//! tagged with the criterion it captures.  `inv` is the machine invariant
//! every step keeps.

use vstd::prelude::*;
use crate::codec::*;
use crate::negotiate::*;

verus! {

// ---------------------------------------------------------------------------
// Endpoints, events, actions
// ---------------------------------------------------------------------------

/// pqt_endpoint: an address and a UDP port, compared, never interpreted.
#[derive(Clone, Copy, Debug)]
pub struct Endpoint {
    pub addr: [u8; 16],
    pub addr_len: u8,
    pub port: u16,
}

pub open spec fn same_addr(a: Endpoint, b: Endpoint) -> bool {
    a.addr_len == b.addr_len && a.addr@ == b.addr@
}

pub open spec fn same_ep(a: Endpoint, b: Endpoint) -> bool {
    same_addr(a, b) && a.port == b.port
}

pub fn addr_eq(a: &Endpoint, b: &Endpoint) -> (r: bool)
    ensures
        r == same_addr(*a, *b),
{
    if a.addr_len != b.addr_len {
        return false;
    }
    let mut i = 0;
    while i < 16
        invariant
            0 <= i <= 16,
            forall|k: int| 0 <= k < i ==> a.addr@[k] == b.addr@[k],
        decreases 16 - i,
    {
        if a.addr[i] != b.addr[i] {
            return false;
        }
        i += 1;
    }
    assert(a.addr@ =~= b.addr@);
    true
}

pub fn ep_eq(a: &Endpoint, b: &Endpoint) -> (r: bool)
    ensures
        r == same_ep(*a, *b),
{
    a.port == b.port && addr_eq(a, b)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Completed,
    Aborted,
    Abandoned,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    InvalidArgument,
    State,
}

/// pqt_xfer_event, without `now_ms`, which `step` takes on its own.
#[derive(Clone, Debug)]
pub enum Event {
    Packet { source: Endpoint, packet: Packet },
    Malformed { source: Endpoint, error: DecErr },
    Timer { generation: u32 },
    DataReady { block: u16, data: Vec<u8> },
    SourceError { code: u16 },
    SinkError { code: u16 },
    Cancel { code: u16 },
}

/// pqt_xfer_action.
#[derive(Debug)]
pub enum Action {
    Send { dest: Endpoint, packet: Packet },
    SetTimer { ms: u32, generation: u32 },
    CancelTimer,
    BindPeer { dest: Endpoint },
    Negotiated { agreed: Agreed },
    RequestData { block: u16 },
    Deliver { block: u16, data: Vec<u8> },
    Done { outcome: Outcome, error_code: u16 },
}

/// PQT_XFER_ACTIONS_MAX.
pub const ACTIONS_MAX: usize = 6;

/// The machine's states (D-F1-1).  Block numbers are the full 16 bits
/// (PQT-SC-104.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Req,
    OackSent,
    Fetch(u16),
    Sent(u16),
    Recv(u16),
    Dally(u16),
    Ended,
}

pub enum TidClass {
    Peer,
    First,
    Foreign(Action),
}

// ---------------------------------------------------------------------------
// What the actions of one step look like
// ---------------------------------------------------------------------------

/// PQT-SC-104.4: no DELIVER of block 0.  PQT-SC-211.1: no DATA sent with a
/// block number outside 1 .. 65535.
pub open spec fn act_ok(a: Action) -> bool {
    &&& (a matches Action::Deliver { block, .. } ==> block >= 1)
    &&& (a matches Action::Send { packet, .. } ==> (packet@ matches SpecPacket::Data { block, .. }
        ==> block >= 1))
}

pub open spec fn all_ok(s: Seq<Action>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> act_ok(#[trigger] s[i])
}

pub open spec fn no_done(s: Seq<Action>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> !(#[trigger] s[i] is Done)
}

/// A list still being built: every action acceptable, and no DONE yet.
pub open spec fn open_list(s: Seq<Action>) -> bool {
    all_ok(s) && no_done(s)
}

/// D-F1-1: every DONE is immediately preceded by CANCEL_TIMER, and nothing
/// follows it (PQT-SC-212.1).
pub open spec fn ends_well(s: Seq<Action>) -> bool {
    &&& s.len() >= 2
    &&& s.last() is Done
    &&& s[s.len() - 2] is CancelTimer
    &&& no_done(s.drop_last())
}

pub open spec fn has_abandon(s: Seq<Action>) -> bool {
    exists|i: int| 0 <= i < s.len() && (#[trigger] s[i] matches Action::Done {
        outcome: Outcome::Abandoned,
        ..
    })
}

pub open spec fn no_send(s: Seq<Action>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> !(#[trigger] s[i] is Send)
}

proof fn lemma_abandon(s: Seq<Action>)
    ensures
        no_done(s) ==> !has_abandon(s),
        ends_well(s) ==> (has_abandon(s) <==> s.last() matches Action::Done {
            outcome: Outcome::Abandoned,
            ..
        }),
{
    if ends_well(s) && has_abandon(s) {
        let i = choose|i: int| 0 <= i < s.len() && (#[trigger] s[i] matches Action::Done {
            outcome: Outcome::Abandoned,
            ..
        });
        if i < s.len() - 1 {
            assert(s.drop_last()[i] == s[i]);
        }
    }
}

fn emit(acts: &mut Vec<Action>, a: Action)
    requires
        open_list(old(acts)@),
        act_ok(a),
        !(a is Done),
    ensures
        final(acts)@ == old(acts)@.push(a),
        open_list(final(acts)@),
{
    acts.push(a);
    assert forall|i: int| 0 <= i < acts@.len() implies act_ok(#[trigger] acts@[i]) && !(
    acts@[i] is Done) by {
        if i < old(acts)@.len() {
            assert(acts@[i] == old(acts)@[i]);
        }
    }
}

/// CANCEL_TIMER then DONE: how every transfer ends.
fn finish(acts: &mut Vec<Action>, outcome: Outcome, error_code: u16)
    requires
        open_list(old(acts)@),
    ensures
        final(acts)@ == old(acts)@.push(Action::CancelTimer).push(
            Action::Done { outcome, error_code },
        ),
        ends_well(final(acts)@),
        all_ok(final(acts)@),
{
    emit(acts, Action::CancelTimer);
    let ghost mid = acts@;
    acts.push(Action::Done { outcome, error_code });
    assert(acts@.drop_last() =~= mid);
    assert forall|i: int| 0 <= i < acts@.len() implies act_ok(#[trigger] acts@[i]) by {
        if i < mid.len() {
            assert(acts@[i] == mid[i]);
        }
    }
}

// ---------------------------------------------------------------------------
// The machine
// ---------------------------------------------------------------------------

pub struct Machine {
    pub cfg: Config,
    pub state: State,
    /// Initiator: where the request went (port 69).
    pub server: Endpoint,
    /// The bound peer, valid when `bound`.
    pub peer: Endpoint,
    pub bound: bool,
    /// Initiator: the request, kept for the OACK check.
    pub request: Packet,
    pub agreed: Agreed,
    /// The last packet sent, resent on a timeout, and where it went.
    pub last: Packet,
    pub last_dest: Endpoint,
    /// SENT(n): DATA n was final.
    pub last_final: bool,
    pub armed: bool,
    pub generation: u32,
    pub rto: u32,
    pub srtt: u64,
    pub rttvar: u64,
    pub have_sample: bool,
    /// When the outstanding packet was first sent, and whether it has been
    /// sent only once (Karn's rule).
    pub sent_ms: u32,
    pub sent_once: bool,
    pub retries: u8,
    /// Octets sent (sender) or delivered (receiver) so far (D-F1-8).
    pub moved: u64,
}

pub open spec fn rto_ok(cfg: Config) -> bool {
    1 <= cfg.rto_min_ms && cfg.rto_min_ms <= cfg.rto_initial_ms && cfg.rto_initial_ms
        <= cfg.rto_max_ms
}

impl Machine {
    /// The machine invariant.
    pub open spec fn inv(&self) -> bool {
        &&& 1 <= self.cfg.rto_min_ms <= self.cfg.rto_max_ms
        &&& self.cfg.rto_min_ms <= self.rto <= self.cfg.rto_max_ms
        &&& self.srtt < 0x1_0000_0000
        &&& self.rttvar < 0x1_0000_0000
        &&& self.agreed.blksize >= BLKSIZE_MIN
        &&& self.retries <= self.cfg.retransmit_max
        &&& self.moved <= self.cfg.tsize_max
        &&& (self.last@ matches SpecPacket::Data { block, .. } ==> block >= 1)
        &&& (self.state is Req ==> self.cfg.role == Role::Initiator)
        &&& (!(self.state is Req || self.state is Ended) ==> self.bound)
        &&& (self.state matches State::Fetch(n) ==> n >= 1 && !self.armed)
        &&& (self.state matches State::Recv(n) ==> n >= 1)
        &&& (self.state matches State::Dally(n) ==> n >= 1)
        // PQT-REQ-211: a sender that may still need block n + 1 has not
        // reached block 65535, so n + 1 never wraps.
        &&& (self.state matches State::Sent(n) ==> n >= 1 && (!self.last_final ==> n < 65535))
    }

    pub fn is_ended(&self) -> (b: bool)
        ensures
            b == (self.state is Ended),
    {
        match self.state {
            State::Ended => true,
            _ => false,
        }
    }

    fn is_req(&self) -> (b: bool)
        ensures
            b == (self.state is Req),
    {
        match self.state {
            State::Req => true,
            _ => false,
        }
    }

    /// D-F1-3: the clamp, evaluated exactly.
    fn clamp_rto(&self, v: u64) -> (r: u32)
        requires
            self.cfg.rto_min_ms <= self.cfg.rto_max_ms,
        ensures
            self.cfg.rto_min_ms <= r <= self.cfg.rto_max_ms,
    {
        if v < self.cfg.rto_min_ms as u64 {
            self.cfg.rto_min_ms
        } else if v > self.cfg.rto_max_ms as u64 {
            self.cfg.rto_max_ms
        } else {
            v as u32
        }
    }

    /// D-F1-3: one round-trip sample, if the outstanding packet was sent
    /// exactly once.  RFC 6298's estimator in integer arithmetic.
    fn sample(&mut self, now_ms: u32)
        requires
            old(self).inv(),
        ensures
            final(self).inv(),
            *final(self) == (Machine {
                rto: final(self).rto,
                srtt: final(self).srtt,
                rttvar: final(self).rttvar,
                have_sample: final(self).have_sample,
                sent_once: final(self).sent_once,
                ..*old(self)
            }),
    {
        if !self.sent_once {
            return;
        }
        let r: u64 = if now_ms >= self.sent_ms {
            (now_ms - self.sent_ms) as u64
        } else {
            now_ms as u64 + 0x1_0000_0000 - self.sent_ms as u64
        };
        if !self.have_sample {
            self.srtt = r;
            self.rttvar = r / 2;
            self.have_sample = true;
        } else {
            let diff = if self.srtt >= r {
                self.srtt - r
            } else {
                r - self.srtt
            };
            let v = 3 * self.rttvar + diff;
            assert(v / 4 < 0x1_0000_0000) by (nonlinear_arith)
                requires
                    v < 4 * 0x1_0000_0000,
            ;
            self.rttvar = v / 4;
            let s = 7 * self.srtt + r;
            assert(s / 8 < 0x1_0000_0000) by (nonlinear_arith)
                requires
                    s < 8 * 0x1_0000_0000,
            ;
            self.srtt = s / 8;
        }
        let k = if 4 * self.rttvar > 1 {
            4 * self.rttvar
        } else {
            1
        };
        self.rto = self.clamp_rto(self.srtt + k);
        self.sent_once = false;
    }

    fn arm(&mut self, acts: &mut Vec<Action>, ms: u32)
        requires
            open_list(old(acts)@),
        ensures
            final(acts)@ == old(acts)@.push(
                Action::SetTimer { ms, generation: final(self).generation },
            ),
            open_list(final(acts)@),
            *final(self) == (Machine {
                armed: true,
                generation: final(self).generation,
                ..*old(self)
            }),
    {
        // One greater than the last.  No transfer of at most 65535 blocks
        // exhausts 32 bits, but stay total regardless.
        self.generation = if self.generation == u32::MAX {
            1
        } else {
            self.generation + 1
        };
        self.armed = true;
        emit(acts, Action::SetTimer { ms, generation: self.generation });
    }

    fn cancel_timer(&mut self, acts: &mut Vec<Action>)
        requires
            open_list(old(acts)@),
        ensures
            final(acts)@ == old(acts)@.push(Action::CancelTimer),
            open_list(final(acts)@),
            *final(self) == (Machine { armed: false, ..*old(self) }),
    {
        self.armed = false;
        emit(acts, Action::CancelTimer);
    }

    /// Send a new packet: it becomes the one resent on a timeout.
    fn transmit(&mut self, acts: &mut Vec<Action>, dest: Endpoint, packet: Packet, now_ms: u32)
        requires
            old(self).inv(),
            !(old(self).state is Fetch),
            open_list(old(acts)@),
            packet@ matches SpecPacket::Data { block, .. } ==> block >= 1,
        ensures
            final(acts)@ == old(acts)@.push(Action::Send { dest, packet }).push(
                Action::SetTimer { ms: old(self).rto, generation: final(self).generation },
            ),
            open_list(final(acts)@),
            final(self).inv(),
            final(self).last@ == packet@,
            *final(self) == (Machine {
                last: final(self).last,
                last_dest: dest,
                sent_ms: now_ms,
                sent_once: true,
                retries: 0,
                armed: true,
                generation: final(self).generation,
                ..*old(self)
            }),
    {
        self.last = packet.dup();
        emit(acts, Action::Send { dest, packet });
        self.last_dest = dest;
        self.sent_ms = now_ms;
        self.sent_once = true;
        self.retries = 0;
        let ms = self.rto;
        self.arm(acts, ms);
    }

    /// CANCEL_TIMER, DONE.
    fn end(&mut self, acts: &mut Vec<Action>, outcome: Outcome, error_code: u16)
        requires
            old(self).inv(),
            open_list(old(acts)@),
        ensures
            final(acts)@ == old(acts)@.push(Action::CancelTimer).push(
                Action::Done { outcome, error_code },
            ),
            ends_well(final(acts)@),
            all_ok(final(acts)@),
            final(self).inv(),
            *final(self) == (Machine { armed: false, state: State::Ended, ..*old(self) }),
    {
        self.armed = false;
        self.state = State::Ended;
        finish(acts, outcome, error_code);
    }

    /// SEND(ERROR code) to the peer, then CANCEL_TIMER, DONE.
    fn fail(&mut self, acts: &mut Vec<Action>, code: u16, outcome: Outcome)
        requires
            old(self).inv(),
            old(self).bound,
            open_list(old(acts)@),
            code <= 8,
        ensures
            final(acts)@.len() == old(acts)@.len() + 3,
            final(acts)@.subrange(0, old(acts)@.len() as int) == old(acts)@,
            (final(acts)@[old(acts)@.len() as int] matches Action::Send {
                dest,
                packet: Packet::Error { code: c, .. },
            } && dest == old(self).peer && c == code),
            final(acts)@[old(acts)@.len() as int + 1] is CancelTimer,
            final(acts)@.last() == (Action::Done { outcome, error_code: code }),
            ends_well(final(acts)@),
            all_ok(final(acts)@),
            final(self).inv(),
            *final(self) == (Machine { armed: false, state: State::Ended, ..*old(self) }),
    {
        let dest = self.peer;
        emit(acts, Action::Send { dest, packet: Packet::Error { code, msg: error_text(code) } });
        let ghost mid = acts@;
        self.end(acts, outcome, code);
        assert(acts@.subrange(0, old(acts)@.len() as int) =~= old(acts)@) by {
            assert(mid.subrange(0, old(acts)@.len() as int) =~= old(acts)@);
        }
    }

    /// The sender's and receiver's ceilings (D-F1-8).
    fn beyond_ceiling(&self, n: u16, len: usize) -> (r: bool)
        requires
            self.inv(),
        ensures
            !r ==> self.moved + len <= self.cfg.tsize_max,
            !r ==> !(n == 65535 && len == self.agreed.blksize),
    {
        (n == 65535 && len == self.agreed.blksize as usize) || (len as u64) > (
        self.cfg.tsize_max as u64) - self.moved
    }
}

/// The text of each ERROR this machine sends.  No behavior depends on it
/// (PQT-REQ-105).
pub fn error_text(code: u16) -> Vec<u8> {
    match code {
        0 => vec![114u8, 101, 116, 114, 97, 110, 115, 109, 105, 115, 115, 105, 111, 110, 115, 32, 101, 120, 104, 97, 117, 115, 116, 101, 100],
        1 => vec![102u8, 105, 108, 101, 32, 110, 111, 116, 32, 102, 111, 117, 110, 100],
        2 => vec![97u8, 99, 99, 101, 115, 115, 32, 118, 105, 111, 108, 97, 116, 105, 111, 110],
        3 => vec![100u8, 105, 115, 107, 32, 102, 117, 108, 108, 32, 111, 114, 32, 115, 105, 122, 101, 32, 108, 105, 109, 105, 116, 32, 101, 120, 99, 101, 101, 100, 101, 100],
        4 => vec![105u8, 108, 108, 101, 103, 97, 108, 32, 84, 70, 84, 80, 32, 111, 112, 101, 114, 97, 116, 105, 111, 110],
        5 => vec![117u8, 110, 107, 110, 111, 119, 110, 32, 116, 114, 97, 110, 115, 102, 101, 114, 32, 73, 68],
        6 => vec![102u8, 105, 108, 101, 32, 97, 108, 114, 101, 97, 100, 121, 32, 101, 120, 105, 115, 116, 115],
        7 => vec![110u8, 111, 32, 115, 117, 99, 104, 32, 117, 115, 101, 114],
        _ => vec![111u8, 112, 116, 105, 111, 110, 32, 110, 101, 103, 111, 116, 105, 97, 116, 105, 111, 110, 32, 114, 101, 102, 117, 115, 101, 100],
    }
}

// ---------------------------------------------------------------------------
// What every step guarantees
// ---------------------------------------------------------------------------

/// PQT-SC-212.1 and D-F1-1, D-F1-2: the machine keeps its invariant; a
/// finished machine refuses every event; a refused event changes nothing; a
/// step emits at most ACTIONS_MAX actions; and DONE appears exactly in the
/// step that ends the machine, last, right after CANCEL_TIMER.
pub open spec fn post_core(old: Machine, new: Machine, r: Result<Vec<Action>, Status>) -> bool {
    &&& new.inv()
    &&& (old.state is Ended ==> r matches Err(Status::State))
    // A peer once bound stays bound, and no machine returns to REQ.
    &&& (old.bound && !(old.state is Req) ==> new.bound && new.peer == old.peer)
    &&& (!(old.state is Req) ==> !(new.state is Req))
    &&& (r is Err ==> new == old)
    &&& (r matches Ok(a) ==> {
        &&& !(old.state is Ended)
        &&& a@.len() <= ACTIONS_MAX
        &&& all_ok(a@)
        &&& (if new.state is Ended {
            ends_well(a@)
        } else {
            no_done(a@)
        })
    })
}

impl Machine {
    fn blank(cfg: Config, server: Endpoint, request: Packet, now_ms: u32) -> (m: Machine)
        requires
            rto_ok(cfg),
        ensures
            m.cfg == cfg,
            m.server == server,
            m.rto == cfg.rto_initial_ms,
            !m.bound,
            !m.armed,
            m.retries == 0,
            m.moved == 0,
            m.srtt == 0,
            m.rttvar == 0,
            m.agreed.blksize == DEFAULT_BLKSIZE,
            m.last@ == (SpecPacket::Ack { block: 0 }),
            m.state is Req,
    {
        Machine {
            cfg,
            state: State::Req,
            server,
            peer: server,
            bound: false,
            request,
            agreed: defaults(),
            last: Packet::Ack { block: 0 },
            last_dest: server,
            last_final: false,
            armed: false,
            generation: 0,
            rto: cfg.rto_initial_ms,
            srtt: 0,
            rttvar: 0,
            have_sample: false,
            sent_ms: now_ms,
            sent_once: false,
            retries: 0,
            moved: 0,
        }
    }

    /// pqt_xfer_start_initiator: SEND(request), SET_TIMER; `REQ`.  Refuses a
    /// request outside the initiator's domain, or a call failing a build
    /// condition (D-F1-6), with no action.
    pub fn start_initiator(
        cfg: Config,
        build: &Build,
        server: Endpoint,
        request: Packet,
        now_ms: u32,
    ) -> (r: Result<(Machine, Vec<Action>), Status>)
        ensures
            r matches Ok((m, a)) ==> {
                &&& m.inv()
                &&& m.state is Req
                &&& a@.len() == 2
                &&& a@[0] matches Action::Send { dest, .. } && dest == server
                &&& a@[1] is SetTimer
                &&& open_list(a@)
            },
            r is Err ==> r->Err_0 == Status::InvalidArgument,
    {
        if !(1 <= cfg.rto_min_ms && cfg.rto_min_ms <= cfg.rto_initial_ms && cfg.rto_initial_ms
            <= cfg.rto_max_ms) {
            return Err(Status::InvalidArgument);
        }
        match cfg.role {
            Role::Initiator => {},
            Role::Responder => {
                return Err(Status::InvalidArgument);
            },
        }
        if !in_domain(&request, &cfg) || !build_conditions(&request, &cfg, build) {
            return Err(Status::InvalidArgument);
        }
        if let Packet::Data { .. } = request {
            return Err(Status::InvalidArgument);
        }
        let mut m = Machine::blank(cfg, server, request.dup(), now_ms);
        let mut acts: Vec<Action> = Vec::new();
        m.transmit(&mut acts, server, request, now_ms);
        Ok((m, acts))
    }

    /// pqt_xfer_start_responder, after the request decision said PROCEED.
    pub fn start_responder(
        cfg: Config,
        peer: Endpoint,
        agreed: Agreed,
        send_oack: bool,
        now_ms: u32,
    ) -> (r: Result<(Machine, Vec<Action>), Status>)
        ensures
            r matches Ok((m, a)) ==> m.inv() && open_list(a@) && a@.len() <= 2,
    {
        if !(1 <= cfg.rto_min_ms && cfg.rto_min_ms <= cfg.rto_initial_ms && cfg.rto_initial_ms
            <= cfg.rto_max_ms) {
            return Err(Status::InvalidArgument);
        }
        if agreed.blksize < BLKSIZE_MIN {
            return Err(Status::InvalidArgument);
        }
        let mut m = Machine::blank(cfg, peer, Packet::Ack { block: 0 }, now_ms);
        m.peer = peer;
        m.bound = true;
        m.agreed = agreed;
        if agreed.timeout_s > 0 {
            m.rto = m.clamp_rto(agreed.timeout_s as u64 * 1000);
        }
        let mut acts: Vec<Action> = Vec::new();
        match (cfg.direction, send_oack) {
            (Direction::Read, true) => {
                m.state = State::OackSent;
                m.transmit(&mut acts, peer, build_oack(&agreed), now_ms);
            },
            (Direction::Read, false) => {
                m.state = State::Fetch(1);
                emit(&mut acts, Action::RequestData { block: 1 });
            },
            (Direction::Write, true) => {
                m.state = State::Recv(1);
                m.transmit(&mut acts, peer, build_oack(&agreed), now_ms);
            },
            (Direction::Write, false) => {
                m.state = State::Recv(1);
                m.transmit(&mut acts, peer, Packet::Ack { block: 0 }, now_ms);
            },
        }
        Ok((m, acts))
    }

    /// pqt_tid_check (PQT-REQ-202).  A foreign datagram's reply is ERROR 5 to
    /// that datagram's own source, never to the peer, and the machine is not
    /// touched (`&self`).
    pub fn tid_check(&self, source: &Endpoint) -> (r: Result<TidClass, Status>)
        ensures
            self.state is Ended ==> r matches Err(Status::State),
            // PQT-SC-202.1
            r matches Ok(TidClass::Foreign(a)) ==> (a matches Action::Send {
                dest,
                packet: Packet::Error { code, .. },
            } && dest == *source && code == 5),
            r matches Ok(TidClass::Peer) ==> self.bound && same_ep(*source, self.peer),
            r matches Ok(TidClass::First) ==> !self.bound && same_addr(*source, self.server),
    {
        if self.is_ended() {
            return Err(Status::State);
        }
        if self.bound {
            if ep_eq(source, &self.peer) {
                return Ok(TidClass::Peer);
            }
        } else if addr_eq(source, &self.server) {
            return Ok(TidClass::First);
        }
        Ok(
            TidClass::Foreign(
                Action::Send { dest: *source, packet: Packet::Error { code: 5, msg: error_text(5) } },
            ),
        )
    }

    /// The machine's agreed parameters.
    pub fn agreed(&self) -> Agreed {
        self.agreed
    }

    // -----------------------------------------------------------------------
    // Events
    // -----------------------------------------------------------------------

    /// TIMER (D-F1-2, D-F1-3).
    fn on_timer(&mut self, generation: u32) -> (r: Result<Vec<Action>, Status>)
        requires
            old(self).inv(),
        ensures
            post_core(*old(self), *final(self), r),
            final(self).rto >= old(self).rto,
    {
        if self.is_ended() {
            return Err(Status::State);
        }
        let mut acts: Vec<Action> = Vec::new();
        if !self.armed || generation != self.generation {
            return Ok(acts);
        }
        match self.state {
            State::Dally(_) => {
                self.end(&mut acts, Outcome::Completed, 0);
            },
            State::Fetch(_) => {
                // No timer is armed in FETCH (inv): unreachable.
            },
            _ => {
                if self.retries < self.cfg.retransmit_max {
                    let doubled: u64 = self.rto as u64 * 2;
                    self.rto = if doubled > self.cfg.rto_max_ms as u64 {
                        self.cfg.rto_max_ms
                    } else {
                        doubled as u32
                    };
                    self.retries = self.retries + 1;
                    self.sent_once = false;
                    let resend = self.last.dup();
                    emit(&mut acts, Action::Send { dest: self.last_dest, packet: resend });
                    let ms = self.rto;
                    self.arm(&mut acts, ms);
                } else if self.bound {
                    self.fail(&mut acts, 0, Outcome::Abandoned);
                } else {
                    self.end(&mut acts, Outcome::Abandoned, 0);
                }
            },
        }
        Ok(acts)
    }

    /// RECV(n) receiving DATA n, its payload within the agreed blksize.
    fn receive(&mut self, acts: &mut Vec<Action>, n: u16, payload: Vec<u8>, now_ms: u32)
        requires
            old(self).inv(),
            old(self).bound,
            old(self).state == State::Recv(n),
            payload@.len() <= old(self).agreed.blksize,
            open_list(old(acts)@),
        ensures
            final(self).inv(),
            final(self).bound == old(self).bound,
            final(self).peer == old(self).peer,
            !(final(self).state is Req),
            final(acts)@.len() <= old(acts)@.len() + 3,
            all_ok(final(acts)@),
            if final(self).state is Ended {
                ends_well(final(acts)@) && final(acts)@.last() matches Action::Done {
                    outcome: Outcome::Aborted,
                    ..
                }
            } else {
                no_done(final(acts)@)
            },
    {
        let len = payload.len();
        if self.beyond_ceiling(n, len) {
            self.fail(acts, 3, Outcome::Aborted);
            return;
        }
        self.moved = self.moved + len as u64;
        let fin = len < self.agreed.blksize as usize;
        emit(acts, Action::Deliver { block: n, data: payload });
        let peer = self.peer;
        if fin {
            self.state = State::Dally(n);
            emit(acts, Action::Send { dest: peer, packet: Packet::Ack { block: n } });
            self.last = Packet::Ack { block: n };
            self.last_dest = peer;
            self.sent_once = false;
            let ms = self.cfg.dally_ms;
            self.arm(acts, ms);
        } else {
            self.state = State::Recv(n + 1);
            self.transmit(acts, peer, Packet::Ack { block: n }, now_ms);
        }
    }

    /// A packet from the bound peer, or, in REQ, from the server's address.
    fn on_packet(&mut self, source: Endpoint, packet: Packet, now_ms: u32) -> (r: Result<
        Vec<Action>,
        Status,
    >)
        requires
            old(self).inv(),
        ensures
            post_core(*old(self), *final(self), r),
            r matches Ok(a) ==> !has_abandon(a@),
            // PQT-SC-206.1: a duplicate (or any other) ACK at a sender is
            // ignored: nothing sent, no timer change, no state change.
            old(self).state matches State::Sent(n) ==> (packet matches Packet::Ack { block } ==> (
            (block != n && same_ep(source, old(self).peer)) ==> (r matches Ok(a) && a@.len() == 0
                && *final(self) == *old(self)))),
            // PQT-SC-207.1: a duplicate DATA gets the previous ACK again, and
            // the expected block and the timer stay as they were.
            old(self).state matches State::Recv(n) ==> (packet matches Packet::Data {
                block,
                payload,
            } ==> ((n >= 2 && block == n - 1 && payload@.len() <= old(self).agreed.blksize
                && same_ep(source, old(self).peer)) ==> (r matches Ok(a) && a@.len() == 1 && a@[0]
                == (Action::Send {
                dest: old(self).peer,
                packet: Packet::Ack { block: (n - 1) as u16 },
            }) && final(self).state == old(self).state && final(self).armed == old(self).armed
                && final(self).generation == old(self).generation))),
            // PQT-SC-204.1: an ERROR from the peer ends the transfer, with
            // nothing sent: aborted, or completed while dallying.
            packet matches Packet::Error { code, .. } ==> ((!(old(self).state is Ended) && ((!(
            old(self).state is Req) && same_ep(source, old(self).peer)) || (old(self).state is Req
                && same_addr(source, old(self).server)))) ==> (r matches Ok(a) && no_send(a@) && a@.last() == (Action::Done {
                outcome: if old(self).state is Dally {
                    Outcome::Completed
                } else {
                    Outcome::Aborted
                },
                error_code: code,
            }))),
    {
        if self.is_ended() {
            return Err(Status::State);
        }
        if self.is_req() {
            if !addr_eq(&source, &self.server) {
                return Err(Status::InvalidArgument);
            }
        } else if !ep_eq(&source, &self.peer) {
            return Err(Status::InvalidArgument);
        }
        let mut acts: Vec<Action> = Vec::new();
        match self.state {
            State::Req => {
                return self.packet_in_req(source, packet, now_ms);
            },
            State::OackSent => {
                match packet {
                    Packet::Ack { block } => {
                        if block == 0 {
                            self.sample(now_ms);
                            self.cancel_timer(&mut acts);
                            emit(&mut acts, Action::RequestData { block: 1 });
                            self.state = State::Fetch(1);
                        }
                    },
                    Packet::Error { code, .. } => {
                        self.end(&mut acts, Outcome::Aborted, code);
                    },
                    _ => {},
                }
            },
            State::Fetch(_) => {
                if let Packet::Error { code, .. } = packet {
                    self.end(&mut acts, Outcome::Aborted, code);
                }
            },
            State::Sent(n) => {
                match packet {
                    Packet::Ack { block } => {
                        if block == n {
                            self.sample(now_ms);
                            if self.last_final {
                                self.end(&mut acts, Outcome::Completed, 0);
                            } else {
                                self.cancel_timer(&mut acts);
                                emit(&mut acts, Action::RequestData { block: n + 1 });
                                self.state = State::Fetch(n + 1);
                            }
                        }
                    },
                    Packet::Error { code, .. } => {
                        self.end(&mut acts, Outcome::Aborted, code);
                    },
                    _ => {},
                }
            },
            State::Recv(n) => {
                match packet {
                    Packet::Data { block, payload } => {
                        if payload.len() > self.agreed.blksize as usize {
                            // Longer than the agreed blksize: malformed.
                            self.fail(&mut acts, 4, Outcome::Aborted);
                        } else if block == n {
                            self.sample(now_ms);
                            self.receive(&mut acts, n, payload, now_ms);
                        } else if n >= 2 && block == n - 1 {
                            let peer = self.peer;
                            emit(&mut acts, Action::Send { dest: peer, packet: Packet::Ack { block } });
                        }
                    },
                    Packet::Error { code, .. } => {
                        self.end(&mut acts, Outcome::Aborted, code);
                    },
                    _ => {},
                }
            },
            State::Dally(n) => {
                match packet {
                    Packet::Data { block, .. } => {
                        if block == n {
                            let peer = self.peer;
                            emit(&mut acts, Action::Send { dest: peer, packet: Packet::Ack { block } });
                        }
                    },
                    Packet::Error { code, .. } => {
                        self.end(&mut acts, Outcome::Completed, code);
                    },
                    _ => {},
                }
            },
            State::Ended => {},
        }
        proof {
            lemma_abandon(acts@);
        }
        Ok(acts)
    }

    /// REQ: the initiator's first reply (D-F1-1).
    fn packet_in_req(&mut self, source: Endpoint, packet: Packet, now_ms: u32) -> (r: Result<
        Vec<Action>,
        Status,
    >)
        requires
            old(self).inv(),
            old(self).state is Req,
            same_addr(source, old(self).server),
        ensures
            post_core(*old(self), *final(self), r),
            r is Ok,
            r matches Ok(a) ==> !has_abandon(a@),
            packet matches Packet::Error { code, .. } ==> (r matches Ok(a) && no_send(a@)
                && a@.last() == (Action::Done { outcome: Outcome::Aborted, error_code: code })),
    {
        let read = match self.cfg.direction {
            Direction::Read => true,
            Direction::Write => false,
        };
        let mut acts: Vec<Action> = Vec::new();
        let expected = match &packet {
            Packet::Oack { .. } => true,
            Packet::Error { .. } => true,
            Packet::Data { block, payload } => read && *block == 1 && payload.len()
                <= DEFAULT_BLKSIZE as usize,
            Packet::Ack { block } => !read && *block == 0,
            _ => false,
        };
        if !expected {
            return Ok(acts);
        }
        emit(&mut acts, Action::BindPeer { dest: source });
        self.peer = source;
        self.bound = true;
        match packet {
            Packet::Error { code, .. } => {
                self.end(&mut acts, Outcome::Aborted, code);
                assert(no_send(acts@)) by {
                    assert forall|i: int| 0 <= i < acts@.len() implies !(#[trigger] acts@[i] is Send) by {
                        assert(acts@ =~= seq![
                            Action::BindPeer { dest: source },
                            Action::CancelTimer,
                            Action::Done { outcome: Outcome::Aborted, error_code: code },
                        ]);
                    }
                }
            },
            Packet::Oack { options } => {
                self.sample(now_ms);
                let oack = Packet::Oack { options };
                match oack_check(&self.request, &oack, &self.cfg) {
                    Some(a) => {
                        self.agreed = a;
                        if a.timeout_s > 0 {
                            self.rto = self.clamp_rto(a.timeout_s as u64 * 1000);
                        }
                        emit(&mut acts, Action::Negotiated { agreed: a });
                        if read {
                            self.state = State::Recv(1);
                            self.transmit(&mut acts, source, Packet::Ack { block: 0 }, now_ms);
                        } else {
                            self.cancel_timer(&mut acts);
                            emit(&mut acts, Action::RequestData { block: 1 });
                            self.state = State::Fetch(1);
                        }
                    },
                    None => {
                        self.fail(&mut acts, 8, Outcome::Aborted);
                    },
                }
            },
            Packet::Data { payload, .. } => {
                if self.cfg.pq_required {
                    self.fail(&mut acts, 8, Outcome::Aborted);
                } else {
                    self.sample(now_ms);
                    self.agreed = defaults();
                    emit(&mut acts, Action::Negotiated { agreed: defaults() });
                    self.state = State::Recv(1);
                    self.receive(&mut acts, 1, payload, now_ms);
                }
            },
            _ => {
                // ACK 0, the first reply to a write.
                if self.cfg.pq_required {
                    self.fail(&mut acts, 8, Outcome::Aborted);
                } else {
                    self.sample(now_ms);
                    self.agreed = defaults();
                    emit(&mut acts, Action::Negotiated { agreed: defaults() });
                    self.cancel_timer(&mut acts);
                    emit(&mut acts, Action::RequestData { block: 1 });
                    self.state = State::Fetch(1);
                }
            },
        }
        proof {
            lemma_abandon(acts@);
        }
        Ok(acts)
    }

    /// MALFORMED: a datagram from the peer that did not decode.
    fn on_malformed(&mut self, source: Endpoint) -> (r: Result<Vec<Action>, Status>)
        requires
            old(self).inv(),
        ensures
            post_core(*old(self), *final(self), r),
            r matches Ok(a) ==> !has_abandon(a@),
    {
        if self.is_ended() {
            return Err(Status::State);
        }
        if self.is_req() {
            if !addr_eq(&source, &self.server) {
                return Err(Status::InvalidArgument);
            }
        } else if !ep_eq(&source, &self.peer) {
            return Err(Status::InvalidArgument);
        }
        let mut acts: Vec<Action> = Vec::new();
        match self.state {
            State::Req | State::Dally(_) => {},
            _ => {
                self.fail(&mut acts, 4, Outcome::Aborted);
            },
        }
        proof {
            lemma_abandon(acts@);
        }
        Ok(acts)
    }

    /// DATA_READY (sender): the driver supplies block n.
    fn on_data_ready(&mut self, block: u16, data: Vec<u8>, now_ms: u32) -> (r: Result<
        Vec<Action>,
        Status,
    >)
        requires
            old(self).inv(),
        ensures
            post_core(*old(self), *final(self), r),
            r matches Ok(a) ==> !has_abandon(a@),
    {
        let n = match self.state {
            State::Fetch(n) => n,
            _ => {
                return Err(Status::State);
            },
        };
        if block != n {
            return Err(Status::State);
        }
        if data.len() > self.agreed.blksize as usize {
            return Err(Status::InvalidArgument);
        }
        let mut acts: Vec<Action> = Vec::new();
        let len = data.len();
        if self.beyond_ceiling(n, len) {
            self.fail(&mut acts, 3, Outcome::Aborted);
        } else {
            self.moved = self.moved + len as u64;
            self.last_final = len < self.agreed.blksize as usize;
            self.state = State::Sent(n);
            let peer = self.peer;
            self.transmit(&mut acts, peer, Packet::Data { block: n, payload: data }, now_ms);
        }
        proof {
            lemma_abandon(acts@);
        }
        Ok(acts)
    }

    /// SOURCE_ERROR, SINK_ERROR, CANCEL.  The state is checked before the
    /// code (D-F1-2).
    fn on_code_event(&mut self, ev: &Event) -> (r: Result<Vec<Action>, Status>)
        requires
            old(self).inv(),
        ensures
            post_core(*old(self), *final(self), r),
            r matches Ok(a) ==> !has_abandon(a@),
    {
        if self.is_ended() {
            return Err(Status::State);
        }
        let code = match ev {
            Event::SourceError { code } => {
                match self.state {
                    State::Fetch(_) => {},
                    _ => {
                        return Err(Status::State);
                    },
                }
                *code
            },
            Event::SinkError { code } => {
                match self.state {
                    State::Recv(_) | State::Dally(_) => {},
                    _ => {
                        return Err(Status::State);
                    },
                }
                *code
            },
            Event::Cancel { code } => *code,
            _ => {
                return Err(Status::State);
            },
        };
        if code > 8 {
            return Err(Status::InvalidArgument);
        }
        let mut acts: Vec<Action> = Vec::new();
        let dallying = match self.state {
            State::Dally(_) => true,
            _ => false,
        };
        match ev {
            Event::Cancel { .. } => {
                if dallying {
                    // The transfer has succeeded; the peer is owed no ERROR.
                    self.end(&mut acts, Outcome::Completed, code);
                } else if self.is_req() {
                    self.end(&mut acts, Outcome::Aborted, code);
                } else {
                    self.fail(&mut acts, code, Outcome::Aborted);
                }
            },
            _ => {
                self.fail(&mut acts, code, Outcome::Aborted);
            },
        }
        proof {
            lemma_abandon(acts@);
        }
        Ok(acts)
    }

    /// pqt_xfer_step: one event in, the actions to perform, in order, out.
    /// For PACKET and MALFORMED, the TID check must have said PEER or FIRST;
    /// any other source is refused with InvalidArgument (PQT-REQ-202).
    pub fn step(&mut self, ev: Event, now_ms: u32) -> (r: Result<Vec<Action>, Status>)
        requires
            old(self).inv(),
        ensures
            post_core(*old(self), *final(self), r),
            // PQT-SC-212.2 and PQT-SC-208.2: only exhausted retransmissions
            // abandon a transfer.
            r matches Ok(a) && has_abandon(a@) ==> ev is Timer,
            // PQT-SC-208.1: a timeout never shortens the next one.
            ev is Timer ==> final(self).rto >= old(self).rto,
            // PQT-SC-206.1
            old(self).state matches State::Sent(n) ==> (ev matches Event::Packet {
                source,
                packet: Packet::Ack { block },
            } ==> ((block != n && same_ep(source, old(self).peer)) ==> (r matches Ok(a)
                && a@.len() == 0 && *final(self) == *old(self)))),
            // PQT-SC-207.1
            old(self).state matches State::Recv(n) ==> (ev matches Event::Packet {
                source,
                packet: Packet::Data { block, payload },
            } ==> ((n >= 2 && block == n - 1 && payload@.len() <= old(self).agreed.blksize
                && same_ep(source, old(self).peer)) ==> (r matches Ok(a) && a@.len() == 1 && a@[0]
                == (Action::Send {
                dest: old(self).peer,
                packet: Packet::Ack { block: (n - 1) as u16 },
            }) && final(self).state == old(self).state && final(self).armed == old(self).armed
                && final(self).generation == old(self).generation))),
            // PQT-SC-204.1
            ev matches Event::Packet { source, packet: Packet::Error { code, .. } } ==> ((!(
            old(self).state is Ended) && ((!(old(self).state is Req) && same_ep(
                source,
                old(self).peer,
            )) || (old(self).state is Req && same_addr(source, old(self).server)))) ==> (r matches Ok(a) && no_send(a@)
                && a@.last() == (Action::Done {
                outcome: if old(self).state is Dally {
                    Outcome::Completed
                } else {
                    Outcome::Aborted
                },
                error_code: code,
            }))),
    {
        match ev {
            Event::Packet { source, packet } => self.on_packet(source, packet, now_ms),
            Event::Malformed { source, .. } => self.on_malformed(source),
            Event::Timer { generation } => self.on_timer(generation),
            Event::DataReady { block, data } => self.on_data_ready(block, data, now_ms),
            _ => self.on_code_event(&ev),
        }
    }
}

} // verus!
