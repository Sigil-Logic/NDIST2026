//! F1: the transfer machine, the TID check, the request decision, and the
//! OACK check (`pqt_transfer.h`; 06-design.md D-F1-1..8).
//!
//! The machine is a function from (state, event) to (state, actions): it reads
//! no clock and touches no socket (PQT-REQ-901).  One type serves both roles
//! and both directions.

use crate::codec::{
    self, ACK, BLKSIZE_MIN, BLKSIZE_RFC_MAX, DATA, DEFAULT_BLKSIZE, DecodeError, ERROR, OACK,
    Packet, RRQ, WRQ, lower, option_value,
};
use crate::common::{
    BuildParams, ComponentInfo, Endpoint, FEATURE_BLKSIZE, FEATURE_PQ, FEATURE_PQ_REQUIRED,
    FEATURE_TIMEOUT, FEATURE_TSIZE, FEATURE_WRITE, IMPLEMENTATION, Outcome, PqtError, Result, U32,
    clamp, require,
};
use crate::crypto::{SID_LEN, XFER_NONCE_LEN};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator = 1,
    Responder = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Read = 1,
    Write = 2,
}

pub const ACCEPTED_BLKSIZE: u8 = 1;
pub const ACCEPTED_TIMEOUT: u8 = 2;
pub const ACCEPTED_TSIZE: u8 = 4;
pub const ACCEPTED_PQ: u8 = 8;
pub const ACCEPTED_NAMES: [(u8, &str); 4] = [
    (ACCEPTED_BLKSIZE, "blksize"),
    (ACCEPTED_TIMEOUT, "timeout"),
    (ACCEPTED_TSIZE, "tsize"),
    (ACCEPTED_PQ, "pq"),
];

/// The options an initiator may name, and the feature each needs.
const KNOWN_OPTIONS: [(&[u8], u32); 5] = [
    (b"blksize", FEATURE_BLKSIZE),
    (b"timeout", FEATURE_TIMEOUT),
    (b"tsize", FEATURE_TSIZE),
    (b"pqsid", FEATURE_PQ),
    (b"pqnonce", FEATURE_PQ),
];

fn known_option_feature(name: &[u8]) -> Option<u32> {
    let n = lower(name);
    KNOWN_OPTIONS.iter().find(|(k, _)| *k == n.as_slice()).map(|(_, f)| *f)
}

pub fn error_text(code: u16) -> &'static str {
    match code {
        0 => "retransmissions exhausted",
        1 => "file not found",
        2 => "access violation",
        3 => "disk full or size ceiling reached",
        4 => "illegal TFTP operation",
        5 => "unknown transfer ID",
        6 => "file already exists",
        7 => "no such user",
        8 => "option refused",
        _ => "",
    }
}

pub fn error_packet(code: u16) -> Packet {
    Packet::error(code, error_text(code))
}

// --- Records -----------------------------------------------------------------

/// `pqt_agreed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agreed {
    pub blksize: u16,
    pub timeout_s: u8,
    pub tsize_known: u8,
    pub tsize: u32,
    pub pq: u8,
    pub accepted: u8,
    pub session_id: [u8; SID_LEN],
    pub xfer_nonce: [u8; XFER_NONCE_LEN],
}

impl Agreed {
    /// Every field zero: a refusal's record.
    pub const fn zeroed() -> Agreed {
        Agreed {
            blksize: 0,
            timeout_s: 0,
            tsize_known: 0,
            tsize: 0,
            pq: 0,
            accepted: 0,
            session_id: [0; SID_LEN],
            xfer_nonce: [0; XFER_NONCE_LEN],
        }
    }
}

impl Default for Agreed {
    /// The defaults: blksize 512, nothing else agreed.
    fn default() -> Agreed {
        Agreed { blksize: DEFAULT_BLKSIZE, ..Agreed::zeroed() }
    }
}

/// `pqt_xfer_config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XferConfig {
    pub role: Role,
    pub direction: Direction,
    pub pq_required: bool,
    pub retransmit_max: u8,
    pub blksize_max: u16,
    pub tsize_max: u32,
    pub rto_initial_ms: u32,
    pub rto_min_ms: u32,
    pub rto_max_ms: u32,
    pub dally_ms: u32,
}

impl XferConfig {
    pub fn new(role: Role, direction: Direction) -> XferConfig {
        XferConfig {
            role,
            direction,
            pq_required: false,
            retransmit_max: 5,
            blksize_max: 1428,
            tsize_max: 67_108_864,
            rto_initial_ms: 1000,
            rto_min_ms: 200,
            rto_max_ms: 8000,
            dally_ms: 3000,
        }
    }
}

/// `pqt_request_facts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RequestFacts {
    pub file_exists: bool,
    pub file_permitted: bool,
    pub resource_protected: bool,
    pub session_valid: bool,
    pub file_size: u32,
    pub space_available: u32,
}

/// `pqt_request_decision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Proceed { send_oack: bool, agreed: Agreed },
    Refuse { error_code: u16 },
}

/// One event for the machine; `now_ms` is the time it happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub now_ms: u32,
    pub kind: EventKind,
}

/// `pqt_xfer_event`'s kinds and their fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    Packet { source: Endpoint, packet: Packet },
    Malformed { source: Endpoint, decode_error: DecodeError },
    Timer { generation: u32 },
    DataReady { block: u16, data: Vec<u8> },
    SourceError { code: u16 },
    SinkError { code: u16 },
    Cancel { code: u16 },
}

impl Event {
    pub fn new(now_ms: u32, kind: EventKind) -> Event {
        Event { now_ms, kind }
    }
}

/// `pqt_xfer_action`.
#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TidClass {
    Peer = 1,
    First = 2,
    Foreign = 3,
}

// --- Option values (D-F1-7) ----------------------------------------------------

/// A decimal: 1 to 10 ASCII digits whose value is below 2^32.
pub fn decimal(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 10 || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let x = v.iter().fold(0u64, |a, &c| a * 10 + u64::from(c - b'0'));
    (x < U32).then_some(x)
}

/// A decimal without a leading zero.
pub fn canonical(v: &[u8]) -> Option<u64> {
    let x = decimal(v)?;
    (v == b"0" || v[0] != b'0').then_some(x)
}

/// `N` octets written as `2N` lowercase hex digits.
pub fn hexval<const N: usize>(v: Option<&[u8]>) -> Option<[u8; N]> {
    let v = v?;
    if v.len() != 2 * N {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (digit(v[2 * i])? << 4) | digit(v[2 * i + 1])?;
    }
    Some(out)
}

pub fn hex(b: &[u8]) -> Vec<u8> {
    const D: &[u8; 16] = b"0123456789abcdef";
    b.iter().flat_map(|&x| [D[(x >> 4) as usize], D[(x & 15) as usize]]).collect()
}

/// The responder's OACK, built from `agreed` alone, in D-F1-7's order.
pub fn oack_from(a: &Agreed) -> Packet {
    let mut p = Packet::new(OACK);
    let mut push = |k: &[u8], v: Vec<u8>| p.options.push((k.to_vec(), v));
    if a.accepted & ACCEPTED_BLKSIZE != 0 {
        push(b"blksize", a.blksize.to_string().into_bytes());
    }
    if a.accepted & ACCEPTED_TIMEOUT != 0 {
        push(b"timeout", a.timeout_s.to_string().into_bytes());
    }
    if a.accepted & ACCEPTED_TSIZE != 0 {
        push(b"tsize", a.tsize.to_string().into_bytes());
    }
    if a.accepted & ACCEPTED_PQ != 0 {
        push(b"pqsid", hex(&a.session_id));
        push(b"pqnonce", hex(&a.xfer_nonce));
    }
    p
}

// --- The request decision (D-F1-4) ---------------------------------------------

pub fn request_decide(req: &Packet, build: &BuildParams, facts: &RequestFacts) -> Result<Decision> {
    require(req.opcode == RRQ || req.opcode == WRQ, PqtError::InvalidArgument)?;
    let refuse = |error_code| Ok(Decision::Refuse { error_code });
    let is_wrq = req.opcode == WRQ;
    if is_wrq && !build.has(FEATURE_WRITE) {
        return refuse(4); // check 2
    }
    if lower(&req.mode) != b"octet" {
        return refuse(4); // check 3
    }
    let sid = hexval::<SID_LEN>(option_value(req, b"pqsid"));
    let nonce = hexval::<XFER_NONCE_LEN>(option_value(req, b"pqnonce"));
    let pq_ok = build.has(FEATURE_PQ) && sid.is_some() && nonce.is_some() && facts.session_valid;
    if facts.resource_protected && !pq_ok {
        return refuse(2); // check 4
    }
    if !facts.file_permitted {
        return refuse(2); // check 5
    }
    if !is_wrq && !facts.file_exists {
        return refuse(1); // check 6
    }
    if is_wrq && facts.file_exists {
        return refuse(6);
    }

    // Negotiation, between checks 6 and 7 (D-F1-7).
    let mut a = Agreed::default();
    if let (Some(v), true) = (option_value(req, b"blksize"), build.has(FEATURE_BLKSIZE))
        && let Some(x) = decimal(v).filter(|x| (BLKSIZE_MIN as u64..=BLKSIZE_RFC_MAX as u64).contains(x)) {
            a.blksize = x.min(build.blksize_max as u64) as u16;
            a.accepted |= ACCEPTED_BLKSIZE;
        }
    if let (Some(v), true) = (option_value(req, b"timeout"), build.has(FEATURE_TIMEOUT))
        && let Some(x) = canonical(v)
            .filter(|x| (build.timeout_min_s as u64..=build.timeout_max_s as u64).contains(x))
        {
            a.timeout_s = x as u8;
            a.accepted |= ACCEPTED_TIMEOUT;
        }
    if let (Some(v), true) = (option_value(req, b"tsize"), build.has(FEATURE_TSIZE)) {
        let x = if is_wrq { canonical(v) } else { decimal(v) };
        if let Some(x) = x.filter(|&x| is_wrq || x == 0) {
            a.tsize_known = 1;
            a.tsize = if is_wrq { x as u32 } else { facts.file_size };
            a.accepted |= ACCEPTED_TSIZE;
        }
    }
    if let (true, Some(s), Some(n)) = (pq_ok, sid, nonce) {
        a.pq = 1;
        a.session_id = s;
        a.xfer_nonce = n;
        a.accepted |= ACCEPTED_PQ;
    }

    if is_wrq && a.tsize_known == 1 && (a.tsize > build.tsize_max || a.tsize > facts.space_available) {
        return refuse(3); // check 7
    }
    let ceiling = (build.tsize_max as i64).min(65535 * a.blksize as i64 - 1);
    if !is_wrq && facts.file_size as i64 > ceiling {
        return refuse(3); // check 8
    }
    Ok(Decision::Proceed { send_oack: a.accepted != 0, agreed: a })
}

// --- The initiator's domain and the OACK check (D-F1-6) --------------------

pub fn in_initiator_domain(req: &Packet, cfg: &XferConfig) -> bool {
    let want = if cfg.direction == Direction::Read { RRQ } else { WRQ };
    if cfg.role != Role::Initiator || req.opcode != want {
        return false;
    }
    if codec::encode(req).is_err() || lower(&req.mode) != b"octet" {
        return false;
    }
    if req.options.iter().any(|(k, _)| known_option_feature(k).is_none()) {
        return false;
    }
    if let Some(v) = option_value(req, b"blksize") {
        match canonical(v) {
            Some(x) if (BLKSIZE_MIN as u64..=cfg.blksize_max as u64).contains(&x) => {}
            _ => return false,
        }
    }
    if let Some(v) = option_value(req, b"timeout") {
        match canonical(v) {
            Some(x) if (1..=255).contains(&x) => {}
            _ => return false,
        }
    }
    if let Some(v) = option_value(req, b"tsize") {
        if cfg.direction == Direction::Read {
            if v != b"0" {
                return false;
            }
        } else {
            match canonical(v) {
                Some(x) if x <= cfg.tsize_max as u64 => {}
                _ => return false,
            }
        }
    }
    let sid_v = option_value(req, b"pqsid");
    let nonce_v = option_value(req, b"pqnonce");
    if sid_v.is_some() != nonce_v.is_some() {
        return false;
    }
    if sid_v.is_some()
        && (hexval::<SID_LEN>(sid_v).is_none() || hexval::<XFER_NONCE_LEN>(nonce_v).is_none())
    {
        return false;
    }
    !(cfg.pq_required && sid_v.is_none())
}

/// D-F1-6's three build conditions, against the build F1 reports.
pub fn meets_build_conditions(req: &Packet, cfg: &XferConfig, build: &BuildParams) -> bool {
    if req.options.len() > build.max_options as usize {
        return false;
    }
    if req
        .options
        .iter()
        .any(|(k, _)| !known_option_feature(k).is_some_and(|f| build.has(f)))
    {
        return false;
    }
    if cfg.direction == Direction::Write && !build.has(FEATURE_WRITE) {
        return false;
    }
    cfg.pq_required == build.has(FEATURE_PQ_REQUIRED)
}

/// `pqt_oack_check`: `Some(agreed)` to accept, `None` to reject.
pub fn oack_check(req: &Packet, oack: &Packet, cfg: &XferConfig) -> Option<Agreed> {
    if !in_initiator_domain(req, cfg) || oack.opcode != OACK {
        return None;
    }
    let requested = |name: &[u8]| option_value(req, name);
    if oack.options.iter().any(|(k, _)| option_find_in(req, k).is_none()) {
        return None;
    }
    let named = |name: &[u8]| option_value(oack, name);
    let mut a = Agreed::default();
    if let Some(v) = named(b"blksize") {
        let asked = decimal(requested(b"blksize")?)?;
        let x = decimal(v).filter(|&x| x >= BLKSIZE_MIN as u64 && x <= asked)?;
        a.blksize = x as u16;
        a.accepted |= ACCEPTED_BLKSIZE;
    }
    if let Some(v) = named(b"timeout") {
        let asked = requested(b"timeout")?;
        if v != asked {
            return None;
        }
        a.timeout_s = decimal(v)? as u8;
        a.accepted |= ACCEPTED_TIMEOUT;
    }
    if let Some(v) = named(b"tsize") {
        let x = decimal(v)?;
        if cfg.direction == Direction::Read {
            if x > cfg.tsize_max as u64 || x > 65535 * a.blksize as u64 - 1 {
                return None;
            }
        } else if Some(v) != requested(b"tsize") {
            return None;
        }
        a.tsize_known = 1;
        a.tsize = x as u32;
        a.accepted |= ACCEPTED_TSIZE;
    }
    for name in [&b"pqsid"[..], b"pqnonce"] {
        if let Some(v) = named(name)
            && Some(v) != requested(name) {
                return None;
            }
    }
    let (has_sid, has_nonce) = (named(b"pqsid").is_some(), named(b"pqnonce").is_some());
    if has_sid != has_nonce || (cfg.pq_required && !has_sid) {
        return None;
    }
    if has_sid {
        a.pq = 1;
        a.session_id = hexval(named(b"pqsid"))?;
        a.xfer_nonce = hexval(named(b"pqnonce"))?;
        a.accepted |= ACCEPTED_PQ;
    }
    Some(a)
}

fn option_find_in(p: &Packet, name: &[u8]) -> Option<usize> {
    codec::option_find(p, name)
}

// --- The machine (D-F1-1..3, D-F1-8) -----------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Req,
    OackSent,
    Fetch,
    Sent,
    Recv,
    Dally,
    Ended,
}

fn check_rto(cfg: &XferConfig) -> Result<()> {
    require(
        1 <= cfg.rto_min_ms && cfg.rto_min_ms <= cfg.rto_initial_ms && cfg.rto_initial_ms <= cfg.rto_max_ms,
        PqtError::InvalidArgument,
    )
}

/// One transfer at one endpoint.  Start it with [`Xfer::start_initiator`] or
/// [`Xfer::start_responder`], and advance it with [`Xfer::step`].
#[derive(Debug, Clone)]
pub struct Xfer {
    cfg: XferConfig,
    #[allow(dead_code)]
    build: BuildParams,
    state: State,
    n: u16,
    peer: Option<Endpoint>,
    server: Option<Endpoint>,
    request: Option<Packet>,
    agreed: Agreed,
    rto: u64,
    srtt: u64,
    rttvar: u64,
    sampled: bool,
    generation: u32,
    armed: bool,
    /// The packet a timeout resends, and where.
    last: Option<(Packet, Endpoint)>,
    sent_ms: u32,
    /// Times `last` was resent on a timeout.
    retries: u8,
    /// Sender: `final(n)`.
    is_final: bool,
    /// Octets sent or delivered so far.
    moved: u64,
    acts: Vec<Action>,
}

impl Xfer {
    fn new(cfg: XferConfig, build: BuildParams) -> Xfer {
        Xfer {
            cfg,
            build,
            state: State::Req,
            n: 0,
            peer: None,
            server: None,
            request: None,
            agreed: Agreed::default(),
            rto: cfg.rto_initial_ms as u64,
            srtt: 0,
            rttvar: 0,
            sampled: false,
            generation: 0,
            armed: false,
            last: None,
            sent_ms: 0,
            retries: 0,
            is_final: false,
            moved: 0,
            acts: Vec::new(),
        }
    }

    /// `pqt_xfer_start_initiator`: send `request` to `server`.
    pub fn start_initiator(
        cfg: &XferConfig,
        server: &Endpoint,
        request: &Packet,
        now_ms: u32,
        build: &BuildParams,
    ) -> Result<(Xfer, Vec<Action>)> {
        check_rto(cfg)?;
        require(in_initiator_domain(request, cfg), PqtError::InvalidArgument)?;
        require(meets_build_conditions(request, cfg, build), PqtError::InvalidArgument)?;
        let mut m = Xfer::new(*cfg, *build);
        m.server = Some(server.clone());
        m.request = Some(request.clone());
        m.send_new(request.clone(), server.clone(), now_ms);
        m.set_timer(m.rto);
        let acts = m.flush();
        Ok((m, acts))
    }

    /// `pqt_xfer_start_responder`, after the request decision said PROCEED.
    pub fn start_responder(
        cfg: &XferConfig,
        peer: &Endpoint,
        agreed: &Agreed,
        send_oack: bool,
        now_ms: u32,
        build: &BuildParams,
    ) -> Result<(Xfer, Vec<Action>)> {
        check_rto(cfg)?;
        require(cfg.role == Role::Responder, PqtError::InvalidArgument)?;
        let mut m = Xfer::new(*cfg, *build);
        m.peer = Some(peer.clone());
        m.agreed = *agreed;
        m.agree_timeout();
        let reading = cfg.direction == Direction::Read;
        if send_oack {
            m.send_new(oack_from(agreed), peer.clone(), now_ms);
            m.set_timer(m.rto);
            (m.state, m.n) = if reading { (State::OackSent, 0) } else { (State::Recv, 1) };
        } else if reading {
            m.emit(Action::RequestData { block: 1 });
            (m.state, m.n) = (State::Fetch, 1);
        } else {
            m.send_new(Packet::ack(0), peer.clone(), now_ms);
            m.set_timer(m.rto);
            (m.state, m.n) = (State::Recv, 1);
        }
        let acts = m.flush();
        Ok((m, acts))
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// The generation of the latest SET_TIMER.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// `pqt_xfer_agreed`.
    pub fn agreed(&self) -> Agreed {
        self.agreed
    }

    /// `pqt_tid_check`: the class of `source`, and for a FOREIGN one the
    /// SEND(ERROR 5) to it.
    pub fn tid_check(&self, source: &Endpoint) -> Result<(TidClass, Option<Action>)> {
        require(self.state != State::Ended, PqtError::State)?;
        let cls = if self.state == State::Req {
            if self.server.as_ref().is_some_and(|s| s.same_address(source)) {
                TidClass::First
            } else {
                TidClass::Foreign
            }
        } else if self.peer.as_ref() == Some(source) {
            TidClass::Peer
        } else {
            TidClass::Foreign
        };
        let reply = (cls == TidClass::Foreign)
            .then(|| Action::Send { dest: source.clone(), packet: error_packet(5) });
        Ok((cls, reply))
    }

    /// `pqt_xfer_step`.
    pub fn step(&mut self, ev: &Event) -> Result<Vec<Action>> {
        require(self.state != State::Ended, PqtError::State)?;
        let now = ev.now_ms;
        let code_ok = |c: u16| require(c <= 8, PqtError::InvalidArgument);
        match &ev.kind {
            EventKind::Packet { source, packet } => {
                let (cls, _) = self.tid_check(source)?;
                require(cls != TidClass::Foreign, PqtError::InvalidArgument)?;
                self.on_packet(source, packet, now);
            }
            EventKind::Malformed { source, .. } => {
                let (cls, _) = self.tid_check(source)?;
                require(cls != TidClass::Foreign, PqtError::InvalidArgument)?;
                if !matches!(self.state, State::Req | State::Dally) {
                    self.abort_send(4);
                }
            }
            EventKind::Timer { generation } => self.on_timer(*generation),
            EventKind::DataReady { block, data } => {
                require(self.state == State::Fetch && *block == self.n, PqtError::State)?;
                require(data.len() <= self.agreed.blksize as usize, PqtError::InvalidArgument)?;
                self.on_data_ready(data, now);
            }
            EventKind::SourceError { code } => {
                require(self.state == State::Fetch, PqtError::State)?;
                code_ok(*code)?;
                self.abort_send(*code);
            }
            EventKind::SinkError { code } => {
                require(matches!(self.state, State::Recv | State::Dally), PqtError::State)?;
                code_ok(*code)?;
                self.abort_send(*code);
            }
            EventKind::Cancel { code } => {
                code_ok(*code)?;
                match self.state {
                    State::Dally => self.done(Outcome::Completed, *code),
                    State::Req => self.done(Outcome::Aborted, *code),
                    _ => self.abort_send(*code),
                }
            }
        }
        Ok(self.flush())
    }

    // -- events ---------------------------------------------------------------

    fn on_packet(&mut self, source: &Endpoint, p: &Packet, now: u32) {
        match self.state {
            State::Req => return self.first_reply(source, p, now),
            State::Dally => {
                if p.opcode == DATA && p.block == self.n {
                    let dest = self.peer_ep();
                    self.emit(Action::Send { dest, packet: Packet::ack(self.n) });
                } else if p.opcode == ERROR {
                    self.done(Outcome::Completed, p.error_code);
                }
                return;
            }
            _ => {}
        }
        if p.opcode == ERROR {
            return self.done(Outcome::Aborted, p.error_code);
        }
        match self.state {
            State::OackSent if p.opcode == ACK && p.block == 0 => {
                self.sample(now);
                self.cancel();
                self.emit(Action::RequestData { block: 1 });
                (self.state, self.n) = (State::Fetch, 1);
            }
            State::Sent if p.opcode == ACK && p.block == self.n => {
                self.sample(now);
                if self.is_final {
                    self.done(Outcome::Completed, 0);
                } else {
                    self.cancel();
                    self.emit(Action::RequestData { block: self.n + 1 });
                    (self.state, self.n) = (State::Fetch, self.n + 1);
                }
            }
            State::Recv if p.opcode == DATA && p.block == self.n => {
                self.recv_data(&p.payload, now, true);
            }
            State::Recv if p.opcode == DATA && self.n >= 2 && p.block == self.n - 1 => {
                let dest = self.peer_ep();
                self.emit(Action::Send { dest, packet: Packet::ack(self.n - 1) });
            }
            _ => {} // every packet no row names: ignored (D-F1-2)
        }
    }

    fn first_reply(&mut self, source: &Endpoint, p: &Packet, now: u32) {
        let reading = self.cfg.direction == Direction::Read;
        let bind = |m: &mut Xfer| {
            m.peer = Some(source.clone());
            m.emit(Action::BindPeer { dest: source.clone() });
        };
        if p.opcode == ERROR {
            bind(self);
            return self.done(Outcome::Aborted, p.error_code);
        }
        if p.opcode == OACK {
            bind(self);
            let req = self.request.as_ref().expect("an initiator holds its request");
            let Some(agreed) = oack_check(req, p, &self.cfg) else {
                return self.abort_send(8);
            };
            self.sample(now);
            self.agreed = agreed;
            self.agree_timeout();
            self.emit(Action::Negotiated { agreed });
            if reading {
                self.send_new(Packet::ack(0), source.clone(), now);
                self.set_timer(self.rto);
                (self.state, self.n) = (State::Recv, 1);
            } else {
                self.cancel();
                self.emit(Action::RequestData { block: 1 });
                (self.state, self.n) = (State::Fetch, 1);
            }
            return;
        }
        let expected = if reading {
            p.opcode == DATA && p.block == 1
        } else {
            p.opcode == ACK && p.block == 0
        };
        if !expected {
            return; // ignored; binds nothing
        }
        bind(self);
        if self.cfg.pq_required {
            return self.abort_send(8); // a downgrade (PQT-REQ-309)
        }
        self.agreed = Agreed::default();
        self.emit(Action::Negotiated { agreed: self.agreed });
        self.sample(now);
        if reading {
            (self.state, self.n) = (State::Recv, 1);
            self.recv_data(&p.payload, now, false);
        } else {
            self.cancel();
            self.emit(Action::RequestData { block: 1 });
            (self.state, self.n) = (State::Fetch, 1);
        }
    }

    fn recv_data(&mut self, payload: &[u8], now: u32, sample: bool) {
        if sample {
            self.sample(now);
        }
        if self.beyond_ceiling(payload.len()) {
            return self.abort_send(3);
        }
        self.moved += payload.len() as u64;
        self.emit(Action::Deliver { block: self.n, data: payload.to_vec() });
        let dest = self.peer_ep();
        self.send_new(Packet::ack(self.n), dest, now);
        if payload.len() < self.agreed.blksize as usize {
            self.set_timer(self.cfg.dally_ms as u64);
            self.state = State::Dally;
        } else {
            self.set_timer(self.rto);
            self.n += 1;
        }
    }

    fn on_data_ready(&mut self, data: &[u8], now: u32) {
        if self.beyond_ceiling(data.len()) {
            return self.abort_send(3);
        }
        self.moved += data.len() as u64;
        self.is_final = data.len() < self.agreed.blksize as usize;
        let dest = self.peer_ep();
        self.send_new(Packet::data(self.n, data.to_vec()), dest, now);
        self.set_timer(self.rto);
        self.state = State::Sent;
    }

    /// D-F1-8: block 65536 would be needed, or the size ceiling is passed.
    fn beyond_ceiling(&self, len: usize) -> bool {
        (self.n == 65535 && len == self.agreed.blksize as usize)
            || self.moved + len as u64 > self.cfg.tsize_max as u64
    }

    fn on_timer(&mut self, generation: u32) {
        if !self.armed || generation != self.generation {
            return; // stale: ignored, OK
        }
        if self.state == State::Dally {
            return self.done(Outcome::Completed, 0);
        }
        if self.retries < self.cfg.retransmit_max {
            self.rto = (2 * self.rto).min(self.cfg.rto_max_ms as u64);
            self.retries += 1;
            let (packet, dest) = self.last.clone().expect("a timer guards a sent packet");
            self.emit(Action::Send { dest, packet });
            self.set_timer(self.rto);
        } else if self.state == State::Req {
            self.done(Outcome::Abandoned, 0);
        } else {
            let dest = self.peer_ep();
            self.emit(Action::Send { dest, packet: error_packet(0) });
            self.done(Outcome::Abandoned, 0);
        }
    }

    // -- helpers ----------------------------------------------------------------

    fn peer_ep(&self) -> Endpoint {
        self.peer.clone().expect("peer is bound")
    }

    fn agree_timeout(&mut self) {
        if self.agreed.timeout_s != 0 {
            self.rto = clamp(
                self.agreed.timeout_s as u64 * 1000,
                self.cfg.rto_min_ms as u64,
                self.cfg.rto_max_ms as u64,
            );
        }
    }

    /// RFC 6298 in integer arithmetic, under Karn's rule (D-F1-3).
    fn sample(&mut self, now: u32) {
        if self.retries != 0 {
            return;
        }
        let r = now.wrapping_sub(self.sent_ms) as u64;
        if !self.sampled {
            (self.srtt, self.rttvar, self.sampled) = (r, r / 2, true);
        } else {
            self.rttvar = (3 * self.rttvar + self.srtt.abs_diff(r)) / 4;
            self.srtt = (7 * self.srtt + r) / 8;
        }
        self.rto = clamp(
            self.srtt + (4 * self.rttvar).max(1),
            self.cfg.rto_min_ms as u64,
            self.cfg.rto_max_ms as u64,
        );
    }

    fn send_new(&mut self, packet: Packet, dest: Endpoint, now: u32) {
        self.last = Some((packet.clone(), dest.clone()));
        self.sent_ms = now;
        self.retries = 0;
        self.emit(Action::Send { dest, packet });
    }

    fn set_timer(&mut self, ms: u64) {
        self.generation += 1;
        self.armed = true;
        self.emit(Action::SetTimer { ms: ms as u32, generation: self.generation });
    }

    fn cancel(&mut self) {
        self.armed = false;
        self.emit(Action::CancelTimer);
    }

    fn done(&mut self, outcome: Outcome, error_code: u16) {
        self.cancel();
        self.emit(Action::Done { outcome, error_code });
        self.state = State::Ended;
    }

    fn abort_send(&mut self, code: u16) {
        let dest = self.peer_ep();
        self.emit(Action::Send { dest, packet: error_packet(code) });
        self.done(Outcome::Aborted, code);
    }

    fn emit(&mut self, a: Action) {
        self.acts.push(a);
    }

    fn flush(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.acts)
    }
}

pub fn info(build: &BuildParams) -> ComponentInfo {
    ComponentInfo { part: "F1", name: "pqt-transfer", implementation: IMPLEMENTATION, params: *build }
}
