"""F1: the transfer machine, the TID check, the request decision, and the
OACK check (pqt_transfer.h; 06-design.md D-F1-1..8).

The machine is a function from (state, event) to (state, actions): it reads
no clock and touches no socket (PQT-REQ-901).  One class serves both roles and
both directions.
"""

from dataclasses import dataclass, field
from typing import List, Optional

from .codec import (ACK, DATA, DEFAULT_BLKSIZE, ERROR, OACK, RRQ, WRQ, BLKSIZE_MIN,
                    BLKSIZE_RFC_MAX, OPTIONS_CAP, Packet, encode, lower, make_error,
                    option_value)
from .common import (ABANDONED, ABORTED, COMPLETED, E_INVALID_ARGUMENT, E_STATE, U32,
                     BuildParams, ComponentInfo, Endpoint, IMPLEMENTATION, PqtError,
                     FEATURE_BLKSIZE, FEATURE_PQ, FEATURE_PQ_REQUIRED, FEATURE_TIMEOUT,
                     FEATURE_TSIZE, FEATURE_WRITE, clamp, require, same_address)
from .crypto import SID_LEN, XFER_NONCE_LEN

INITIATOR, RESPONDER = 1, 2
READ, WRITE = 1, 2

ACCEPTED_BLKSIZE, ACCEPTED_TIMEOUT, ACCEPTED_TSIZE, ACCEPTED_PQ = 1, 2, 4, 8
ACCEPTED_NAMES = [(ACCEPTED_BLKSIZE, "blksize"), (ACCEPTED_TIMEOUT, "timeout"),
                  (ACCEPTED_TSIZE, "tsize"), (ACCEPTED_PQ, "pq")]

KNOWN_OPTIONS = {b"blksize": FEATURE_BLKSIZE, b"timeout": FEATURE_TIMEOUT,
                 b"tsize": FEATURE_TSIZE, b"pqsid": FEATURE_PQ, b"pqnonce": FEATURE_PQ}

ERROR_TEXT = {0: "retransmissions exhausted", 1: "file not found",
              2: "access violation", 3: "disk full or size ceiling reached",
              4: "illegal TFTP operation", 5: "unknown transfer ID",
              6: "file already exists", 7: "no such user", 8: "option refused"}


def error_packet(code: int) -> Packet:
    return make_error(code, ERROR_TEXT.get(code, ""))


# --- Records ------------------------------------------------------------

@dataclass
class Agreed:
    """pqt_agreed."""
    blksize: int = DEFAULT_BLKSIZE
    timeout_s: int = 0
    tsize_known: int = 0
    tsize: int = 0
    pq: int = 0
    accepted: int = 0
    session_id: bytes = bytes(SID_LEN)
    xfer_nonce: bytes = bytes(XFER_NONCE_LEN)


@dataclass
class XferConfig:
    """pqt_xfer_config."""
    role: int = INITIATOR
    direction: int = READ
    pq_required: int = 0
    retransmit_max: int = 5
    blksize_max: int = 1428
    tsize_max: int = 67108864
    rto_initial_ms: int = 1000
    rto_min_ms: int = 200
    rto_max_ms: int = 8000
    dally_ms: int = 3000


@dataclass
class RequestFacts:
    """pqt_request_facts."""
    file_exists: int = 0
    file_permitted: int = 0
    resource_protected: int = 0
    session_valid: int = 0
    file_size: int = 0
    space_available: int = 0


PROCEED, REFUSE = 1, 2
OACK_ACCEPT, OACK_REJECT = 1, 2


@dataclass
class Decision:
    """pqt_request_decision."""
    verdict: int
    send_oack: int = 0
    error_code: int = 0
    agreed: Agreed = field(default_factory=lambda: Agreed(blksize=0))


@dataclass
class Event:
    """pqt_xfer_event.  kind is one of PACKET, MALFORMED, TIMER, DATA_READY,
    SOURCE_ERROR, SINK_ERROR, CANCEL."""
    kind: str
    now_ms: int = 0
    source: Optional[Endpoint] = None
    packet: Optional[Packet] = None
    decode_error: int = 0
    generation: int = 0
    block: int = 0
    error_code: int = 0
    data: bytes = b""


@dataclass
class Action:
    """pqt_xfer_action.  kind is one of SEND, SET_TIMER, CANCEL_TIMER,
    BIND_PEER, NEGOTIATED, REQUEST_DATA, DELIVER, DONE."""
    kind: str
    dest: Optional[Endpoint] = None
    packet: Optional[Packet] = None
    ms: int = 0
    generation: int = 0
    block: int = 0
    data: bytes = b""
    agreed: Optional[Agreed] = None
    outcome: int = 0
    error_code: int = 0


TID_PEER, TID_FIRST, TID_FOREIGN = 1, 2, 3

# --- Option values (D-F1-7) ---------------------------------------------


def decimal(v: bytes) -> Optional[int]:
    """1 to 10 ASCII digits whose value is below 2^32."""
    if not 1 <= len(v) <= 10 or not all(0x30 <= c <= 0x39 for c in v):
        return None
    x = int(v)
    return x if x < U32 else None


def canonical(v: bytes) -> Optional[int]:
    """A decimal without a leading zero."""
    x = decimal(v)
    return x if x is not None and (v == b"0" or v[0:1] != b"0") else None


def hexval(v: Optional[bytes], n: int) -> Optional[bytes]:
    """n octets written as 2n lowercase hex digits."""
    if v is None or len(v) != 2 * n or not all(c in b"0123456789abcdef" for c in v):
        return None
    return bytes.fromhex(v.decode("ascii"))


def oack_from(agreed: Agreed) -> Packet:
    """The responder's OACK, built from agreed alone, in D-F1-7's order."""
    opts = []
    if agreed.accepted & ACCEPTED_BLKSIZE:
        opts.append((b"blksize", str(agreed.blksize).encode()))
    if agreed.accepted & ACCEPTED_TIMEOUT:
        opts.append((b"timeout", str(agreed.timeout_s).encode()))
    if agreed.accepted & ACCEPTED_TSIZE:
        opts.append((b"tsize", str(agreed.tsize).encode()))
    if agreed.accepted & ACCEPTED_PQ:
        opts.append((b"pqsid", agreed.session_id.hex().encode()))
        opts.append((b"pqnonce", agreed.xfer_nonce.hex().encode()))
    return Packet(OACK, options=opts)


# --- Request decision (D-F1-4) ------------------------------------------


def request_decide(req: Packet, build: BuildParams, facts: RequestFacts) -> Decision:
    require(req is not None and req.opcode in (RRQ, WRQ), why="not a request")
    refuse = lambda code: Decision(REFUSE, error_code=code)
    is_wrq = req.opcode == WRQ
    if is_wrq and not build.has(FEATURE_WRITE):                       # 2
        return refuse(4)
    if lower(req.mode) != b"octet":                                   # 3
        return refuse(4)
    sid = hexval(option_value(req, b"pqsid"), SID_LEN)
    nonce = hexval(option_value(req, b"pqnonce"), XFER_NONCE_LEN)
    pq_ok = (build.has(FEATURE_PQ) and sid is not None and nonce is not None
             and bool(facts.session_valid))
    if facts.resource_protected and not pq_ok:                        # 4
        return refuse(2)
    if not facts.file_permitted:                                      # 5
        return refuse(2)
    if not is_wrq and not facts.file_exists:                          # 6
        return refuse(1)
    if is_wrq and facts.file_exists:
        return refuse(6)

    a = Agreed()                                                      # D-F1-7
    v = option_value(req, b"blksize")
    if v is not None and build.has(FEATURE_BLKSIZE):
        x = decimal(v)
        if x is not None and BLKSIZE_MIN <= x <= BLKSIZE_RFC_MAX:
            a.blksize = min(x, build.blksize_max)
            a.accepted |= ACCEPTED_BLKSIZE
    v = option_value(req, b"timeout")
    if v is not None and build.has(FEATURE_TIMEOUT):
        x = canonical(v)
        if x is not None and build.timeout_min_s <= x <= build.timeout_max_s:
            a.timeout_s = x
            a.accepted |= ACCEPTED_TIMEOUT
    v = option_value(req, b"tsize")
    if v is not None and build.has(FEATURE_TSIZE):
        x = canonical(v) if is_wrq else decimal(v)
        if x is not None and (is_wrq or x == 0):
            a.tsize_known, a.tsize = 1, (x if is_wrq else facts.file_size)
            a.accepted |= ACCEPTED_TSIZE
    if pq_ok:
        a.pq, a.session_id, a.xfer_nonce = 1, sid, nonce
        a.accepted |= ACCEPTED_PQ

    if is_wrq and a.tsize_known and (a.tsize > build.tsize_max
                                     or a.tsize > facts.space_available):   # 7
        return refuse(3)
    if not is_wrq and facts.file_size > min(build.tsize_max,
                                            65535 * a.blksize - 1):        # 8
        return refuse(3)
    return Decision(PROCEED, send_oack=int(a.accepted != 0), agreed=a)


# --- The initiator's domain and OACK check (D-F1-6) ---------------------


def in_initiator_domain(req: Packet, cfg: XferConfig) -> bool:
    if req is None or cfg.role != INITIATOR:
        return False
    if req.opcode != (RRQ if cfg.direction == READ else WRQ) or cfg.direction not in (READ, WRITE):
        return False
    try:
        encode(req)
    except PqtError:
        return False
    if lower(req.mode) != b"octet":
        return False
    if any(lower(k) not in KNOWN_OPTIONS for k, _ in req.options):
        return False
    v = option_value(req, b"blksize")
    if v is not None:
        x = canonical(v)
        if x is None or not BLKSIZE_MIN <= x <= cfg.blksize_max:
            return False
    v = option_value(req, b"timeout")
    if v is not None:
        x = canonical(v)
        if x is None or not 1 <= x <= 255:
            return False
    v = option_value(req, b"tsize")
    if v is not None:
        if cfg.direction == READ:
            if v != b"0":
                return False
        else:
            x = canonical(v)
            if x is None or x > cfg.tsize_max:
                return False
    sid_v, nonce_v = option_value(req, b"pqsid"), option_value(req, b"pqnonce")
    if (sid_v is None) != (nonce_v is None):
        return False
    if sid_v is not None and (hexval(sid_v, SID_LEN) is None
                              or hexval(nonce_v, XFER_NONCE_LEN) is None):
        return False
    if cfg.pq_required and sid_v is None:
        return False
    return True


def meets_build_conditions(req: Packet, cfg: XferConfig, build: BuildParams) -> bool:
    if len(req.options) > build.max_options:
        return False
    if any(not build.has(KNOWN_OPTIONS[lower(k)]) for k, _ in req.options):
        return False
    if cfg.direction == WRITE and not build.has(FEATURE_WRITE):
        return False
    return bool(cfg.pq_required) == build.has(FEATURE_PQ_REQUIRED)


def oack_check(req: Packet, oack: Packet, cfg: XferConfig):
    """(verdict, agreed): agreed is None on REJECT."""
    reject = (OACK_REJECT, None)
    if not in_initiator_domain(req, cfg) or oack is None or oack.opcode != OACK:
        return reject
    requested = {lower(k): v for k, v in req.options}
    named = {}
    for k, v in oack.options:
        if lower(k) not in requested:
            return reject
        named[lower(k)] = v
    a = Agreed()
    if b"blksize" in named:
        x = decimal(named[b"blksize"])
        if x is None or x < BLKSIZE_MIN or x > int(requested[b"blksize"]):
            return reject
        a.blksize, a.accepted = x, a.accepted | ACCEPTED_BLKSIZE
    if b"timeout" in named:
        if named[b"timeout"] != requested[b"timeout"]:
            return reject
        a.timeout_s, a.accepted = int(named[b"timeout"]), a.accepted | ACCEPTED_TIMEOUT
    if b"tsize" in named:
        x = decimal(named[b"tsize"])
        if x is None:
            return reject
        if cfg.direction == READ:
            if x > cfg.tsize_max or x > 65535 * a.blksize - 1:
                return reject
        elif named[b"tsize"] != requested[b"tsize"]:
            return reject
        a.tsize_known, a.tsize = 1, x
        a.accepted |= ACCEPTED_TSIZE
    for name in (b"pqsid", b"pqnonce"):
        if name in named and named[name] != requested[name]:
            return reject
    has_sid, has_nonce = b"pqsid" in named, b"pqnonce" in named
    if has_sid != has_nonce:
        return reject
    if cfg.pq_required and not has_sid:
        return reject
    if has_sid:
        a.pq = 1
        a.session_id = hexval(named[b"pqsid"], SID_LEN)
        a.xfer_nonce = hexval(named[b"pqnonce"], XFER_NONCE_LEN)
        a.accepted |= ACCEPTED_PQ
    return OACK_ACCEPT, a


# --- The machine (D-F1-1..3, D-F1-8) ------------------------------------

REQ, OACK_SENT, FETCH, SENT, RECV, DALLY, ENDED = (
    "REQ", "OACK_SENT", "FETCH", "SENT", "RECV", "DALLY", "ENDED")


def _check_rto(cfg: XferConfig) -> None:
    require(1 <= cfg.rto_min_ms <= cfg.rto_initial_ms <= cfg.rto_max_ms < U32,
            why="rto_min <= rto_initial <= rto_max")


class Xfer:
    """One transfer at one endpoint.  Build with start_initiator or
    start_responder; advance with step."""

    def __init__(self, cfg: XferConfig, build: BuildParams):
        self.cfg = cfg
        self.build = build
        self.state = REQ
        self.n = 0
        self.peer: Optional[Endpoint] = None
        self.server: Optional[Endpoint] = None
        self.request: Optional[Packet] = None
        self.agreed = Agreed()
        self.rto = cfg.rto_initial_ms
        self.srtt = 0
        self.rttvar = 0
        self.sampled = False
        self.generation = 0
        self.armed = False
        self.last: Optional[Packet] = None      # retransmitted on timeout
        self.last_dest: Optional[Endpoint] = None
        self.sent_ms = 0
        self.retries = 0                        # times `last` was resent
        self.final = False                      # sender: final(n)
        self.moved = 0                          # octets sent or delivered
        self._acts: List[Action] = []

    # -- starting ----------------------------------------------------------

    @classmethod
    def start_initiator(cls, cfg: XferConfig, server: Endpoint, request: Packet,
                        now_ms: int, build: BuildParams):
        _check_rto(cfg)
        require(in_initiator_domain(request, cfg), why="request outside the initiator's domain")
        require(meets_build_conditions(request, cfg, build), why="build conditions")
        m = cls(cfg, build)
        m.server, m.request = server, request.copy()
        m.state = REQ
        m._send_new(m.request, server, now_ms)
        m._set_timer(m.rto)
        return m, m._flush()

    @classmethod
    def start_responder(cls, cfg: XferConfig, peer: Endpoint, agreed: Agreed,
                        send_oack: int, now_ms: int, build: BuildParams = None):
        _check_rto(cfg)
        require(cfg.role == RESPONDER and cfg.direction in (READ, WRITE), why="role")
        m = cls(cfg, build or BuildParams())
        m.peer, m.agreed = peer, agreed
        m._agree_timeout()
        if send_oack:
            m._send_new(oack_from(agreed), peer, now_ms)
            m._set_timer(m.rto)
            m.state, m.n = (OACK_SENT, 0) if cfg.direction == READ else (RECV, 1)
        elif cfg.direction == READ:
            m._emit("REQUEST_DATA", block=1)
            m.state, m.n = FETCH, 1
        else:
            m._send_new(Packet(ACK, block=0), peer, now_ms)
            m._set_timer(m.rto)
            m.state, m.n = RECV, 1
        return m, m._flush()

    # -- the TID check (PQT-AC-02) -------------------------------------------

    def tid_check(self, source: Endpoint):
        """(class, reply): reply is the SEND(ERROR 5) for a FOREIGN source."""
        if self.state == ENDED:
            raise PqtError(E_STATE, "ended")
        if self.state == REQ:
            cls = TID_FIRST if same_address(source, self.server) else TID_FOREIGN
        else:
            cls = TID_PEER if source == self.peer else TID_FOREIGN
        reply = Action("SEND", dest=source, packet=error_packet(5)) if cls == TID_FOREIGN else None
        return cls, reply

    # -- stepping ------------------------------------------------------------

    def step(self, ev: Event) -> List[Action]:
        if self.state == ENDED:
            raise PqtError(E_STATE, "ended")
        k = ev.kind
        if k in ("PACKET", "MALFORMED"):
            cls, _ = self.tid_check(ev.source)
            require(cls != TID_FOREIGN, why="foreign source")
            if k == "PACKET":
                self._packet(ev)
            else:
                self._malformed(ev)
        elif k == "TIMER":
            self._timer(ev)
        elif k == "DATA_READY":
            require(self.state == FETCH and ev.block == self.n, E_STATE, "not fetching that block")
            require(len(ev.data) <= self.agreed.blksize, why="more than blksize")
            self._data_ready(ev)
        elif k == "SOURCE_ERROR":
            require(self.state == FETCH, E_STATE, "not fetching")
            require(0 <= ev.error_code <= 8, why="code")
            self._abort_send(ev.error_code)
        elif k == "SINK_ERROR":
            require(self.state in (RECV, DALLY), E_STATE, "not receiving")
            require(0 <= ev.error_code <= 8, why="code")
            self._abort_send(ev.error_code)
        elif k == "CANCEL":
            require(0 <= ev.error_code <= 8, why="code")
            if self.state == DALLY:
                self._done(COMPLETED, ev.error_code)
            elif self.state == REQ:
                self._done(ABORTED, ev.error_code)
            else:
                self._abort_send(ev.error_code)
        else:
            raise PqtError(E_INVALID_ARGUMENT, f"event {k}")
        return self._flush()

    def agreed_values(self) -> Agreed:
        return self.agreed

    # -- events --------------------------------------------------------------

    def _packet(self, ev: Event) -> None:
        p, now = ev.packet, ev.now_ms
        if self.state == REQ:
            return self._first_reply(ev)
        if self.state == DALLY:
            if p.opcode == DATA and p.block == self.n:
                self._emit("SEND", dest=self.peer, packet=Packet(ACK, block=self.n))
            elif p.opcode == ERROR:
                self._done(COMPLETED, p.error_code)
            return
        if p.opcode == ERROR:
            return self._done(ABORTED, p.error_code)
        if self.state == OACK_SENT:
            if p.opcode == ACK and p.block == 0:
                self._sample(now)
                self._cancel()
                self._emit("REQUEST_DATA", block=1)
                self.state, self.n = FETCH, 1
        elif self.state == SENT:
            if p.opcode == ACK and p.block == self.n:
                self._sample(now)
                if self.final:
                    self._done(COMPLETED, 0)
                else:
                    self._cancel()
                    self._emit("REQUEST_DATA", block=self.n + 1)
                    self.state, self.n = FETCH, self.n + 1
        elif self.state == RECV:
            if p.opcode == DATA and p.block == self.n:
                self._recv_data(p, now, sample=True)
            elif p.opcode == DATA and self.n >= 2 and p.block == self.n - 1:
                self._emit("SEND", dest=self.peer, packet=Packet(ACK, block=self.n - 1))
        # FETCH, and every packet no row names: ignored (D-F1-2).

    def _first_reply(self, ev: Event) -> None:
        p, now = ev.packet, ev.now_ms
        reading = self.cfg.direction == READ
        bind = lambda: (setattr(self, "peer", ev.source),
                        self._emit("BIND_PEER", dest=ev.source))
        if p.opcode == ERROR:
            bind()
            return self._done(ABORTED, p.error_code)
        if p.opcode == OACK:
            bind()
            verdict, agreed = oack_check(self.request, p, self.cfg)
            if verdict != OACK_ACCEPT:
                return self._abort_send(8)
            self._sample(now)
            self.agreed = agreed
            self._agree_timeout()
            self._emit("NEGOTIATED", agreed=agreed)
            if reading:
                self._send_new(Packet(ACK, block=0), self.peer, now)
                self._set_timer(self.rto)
                self.state, self.n = RECV, 1
            else:
                self._cancel()
                self._emit("REQUEST_DATA", block=1)
                self.state, self.n = FETCH, 1
            return
        expected = (p.opcode == DATA and p.block == 1) if reading else (p.opcode == ACK and p.block == 0)
        if not expected:
            return                                   # ignored; binds nothing
        bind()
        if self.cfg.pq_required:
            return self._abort_send(8)               # a downgrade (PQT-REQ-309)
        self.agreed = Agreed()
        self._emit("NEGOTIATED", agreed=self.agreed)
        self._sample(now)
        if reading:
            self.state, self.n = RECV, 1
            self._recv_data(p, now, sample=False)
        else:
            self._cancel()
            self._emit("REQUEST_DATA", block=1)
            self.state, self.n = FETCH, 1

    def _recv_data(self, p: Packet, now: int, sample: bool) -> None:
        if sample:
            self._sample(now)
        if self._beyond_ceiling(self.n, len(p.payload)):
            return self._abort_send(3)
        self.moved += len(p.payload)
        self._emit("DELIVER", block=self.n, data=p.payload)
        self._send_new(Packet(ACK, block=self.n), self.peer, now)
        if len(p.payload) < self.agreed.blksize:
            self._set_timer(self.cfg.dally_ms)
            self.state = DALLY
        else:
            self._set_timer(self.rto)
            self.n += 1

    def _data_ready(self, ev: Event) -> None:
        if self._beyond_ceiling(self.n, len(ev.data)):
            return self._abort_send(3)
        self.moved += len(ev.data)
        self.final = len(ev.data) < self.agreed.blksize
        self._send_new(Packet(DATA, block=self.n, payload=bytes(ev.data)), self.peer, ev.now_ms)
        self._set_timer(self.rto)
        self.state = SENT

    def _beyond_ceiling(self, n: int, length: int) -> bool:
        """D-F1-8: block 65536 would be needed, or the size ceiling passed."""
        return ((n == 65535 and length == self.agreed.blksize)
                or self.moved + length > self.cfg.tsize_max)

    def _malformed(self, ev: Event) -> None:
        if self.state in (REQ, DALLY):
            return                                   # ignored
        self._abort_send(4)

    def _timer(self, ev: Event) -> None:
        if not self.armed or ev.generation != self.generation:
            return                                   # stale: ignored, OK
        if self.state == DALLY:
            return self._done(COMPLETED, 0)
        if self.retries < self.cfg.retransmit_max:
            self.rto = min(2 * self.rto, self.cfg.rto_max_ms)
            self.retries += 1
            self._emit("SEND", dest=self.last_dest, packet=self.last)
            self._set_timer(self.rto)
        elif self.state == REQ:
            self._done(ABANDONED, 0)
        else:
            self._emit("SEND", dest=self.peer, packet=error_packet(0))
            self._done(ABANDONED, 0)

    # -- helpers -------------------------------------------------------------

    def _agree_timeout(self) -> None:
        if self.agreed.timeout_s:
            self.rto = clamp(self.agreed.timeout_s * 1000, self.cfg.rto_min_ms,
                             self.cfg.rto_max_ms)

    def _sample(self, now: int) -> None:
        """RFC 6298 in integer arithmetic, under Karn's rule (D-F1-3)."""
        if self.retries != 0:
            return
        r = (now - self.sent_ms) % U32
        if not self.sampled:
            self.srtt, self.rttvar, self.sampled = r, r // 2, True
        else:
            self.rttvar = (3 * self.rttvar + abs(self.srtt - r)) // 4
            self.srtt = (7 * self.srtt + r) // 8
        self.rto = clamp(self.srtt + max(1, 4 * self.rttvar),
                         self.cfg.rto_min_ms, self.cfg.rto_max_ms)

    def _send_new(self, pkt: Packet, dest: Endpoint, now: int) -> None:
        self.last, self.last_dest, self.sent_ms, self.retries = pkt, dest, now, 0
        self._emit("SEND", dest=dest, packet=pkt)

    def _set_timer(self, ms: int) -> None:
        self.generation += 1
        self.armed = True
        self._emit("SET_TIMER", ms=ms, generation=self.generation)

    def _cancel(self) -> None:
        self.armed = False
        self._emit("CANCEL_TIMER")

    def _done(self, outcome: int, code: int) -> None:
        self._cancel()
        self._emit("DONE", outcome=outcome, error_code=code)
        self.state = ENDED

    def _abort_send(self, code: int) -> None:
        self._emit("SEND", dest=self.peer, packet=error_packet(code))
        self._done(ABORTED, code)

    def _emit(self, kind: str, **kw) -> None:
        self._acts.append(Action(kind, **kw))

    def _flush(self) -> List[Action]:
        acts, self._acts = self._acts, []
        return acts


def info(build: BuildParams = None) -> ComponentInfo:
    return ComponentInfo("F1", "pqt-transfer", IMPLEMENTATION, build or BuildParams())
