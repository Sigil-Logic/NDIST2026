"""F3: the PQ session handshake and its binding to each transfer
(pqt_handshake.h; 06-design.md D-F3-1..4)."""

from dataclasses import dataclass
from typing import List, Optional

from .codec import ERROR, KEMINIT, KEMREPLY, HS_VERSION, SUITE_V1, Packet, lower
from .common import (ABANDONED, ABORTED, E_INVALID_ARGUMENT, E_STATE, U32, BuildParams,
                     ComponentInfo, Endpoint, FEATURE_PQ, FEATURE_REFUSE_WHEN_FULL,
                     IMPLEMENTATION, PqtError, require)
from .crypto import (HS_NONCE_LEN, KEM_ENTROPY_LEN, KEM_PK_LEN, SID_LEN, SIG_VK_LEN,
                     CryptoOps, lp)
from .transfer import Agreed, Event

L_TRANSCRIPT = b"PQT-v1 transcript"
L_SESSION = b"PQT-v1 session"
L_CONFIRM = b"PQT-v1 confirm"
L_TRANSFER = b"PQT-v1 transfer"
L_DATA = b"PQT-v1 data"
L_ACK = b"PQT-v1 ack"


@dataclass
class TrustAnchors:
    """pqt_trust_anchors."""
    server_kem_pk: bytes = bytes(KEM_PK_LEN)
    vendor_sig_vk: bytes = bytes(SIG_VK_LEN)


@dataclass
class XferKeys:
    """pqt_xfer_keys."""
    data_key: bytes
    ack_key: bytes


@dataclass
class HsConfig:
    """pqt_hs_config."""
    retransmit_max: int = 5
    auth_failure_max: int = 8
    rto_initial_ms: int = 1000
    rto_max_ms: int = 8000


@dataclass
class HsAction:
    """pqt_hs_action.  kind: NONE, SEND, SET_TIMER, CANCEL_TIMER,
    ESTABLISHED, FAILED."""
    kind: str
    dest: Optional[Endpoint] = None
    packet: Optional[Packet] = None
    ms: int = 0
    generation: int = 0
    session_id: bytes = b""
    outcome: int = 0
    error_code: int = 0


# --- Key schedule (D-F3-2, D-F3-3) --------------------------------------


def session_keys(ops: CryptoOps, pk: bytes, nonce: bytes, ct: bytes, ss: bytes):
    """(sid, Ks, confirm) for one KEM exchange."""
    th = ops.hash(L_TRANSCRIPT + ops.hash(pk) + nonce + ct)
    sid = th[:SID_LEN]
    ks = ops.kdf(ss, L_SESSION, th)
    kc = ops.kdf(ks, L_CONFIRM)
    return sid, ks, ops.mac(kc, sid)


def binding(request: Packet, agreed: Agreed) -> bytes:
    """B: the request's meaning and the agreed values (D-F3-3)."""
    b = request.opcode.to_bytes(2, "big") + lp(request.filename) + lp(lower(request.mode))
    b += len(request.options).to_bytes(2, "big")
    for name, value in sorted(request.options, key=lambda o: lower(o[0])):
        b += lp(lower(name)) + lp(value)
    a = (agreed.blksize.to_bytes(2, "big") + bytes([agreed.timeout_s, agreed.tsize_known])
         + agreed.tsize.to_bytes(4, "big") + bytes([agreed.pq, agreed.accepted])
         + bytes(agreed.session_id) + bytes(agreed.xfer_nonce))
    assert len(a) == 34
    return b + a


def transfer_keys(ops: CryptoOps, ks: bytes, request: Packet, agreed: Agreed) -> XferKeys:
    kx = ops.kdf(ks, L_TRANSFER, ops.hash(binding(request, agreed)))
    return XferKeys(ops.kdf(kx, L_DATA), ops.kdf(kx, L_ACK))


# --- Initiator (PQT-AC-05) ----------------------------------------------

WAIT, UP, DOWN, WIPED = "WAIT", "UP", "DOWN", "WIPED"


class HsInitiator:

    def __init__(self):
        raise TypeError("use HsInitiator.start")

    @classmethod
    def start(cls, cfg: HsConfig, ops: CryptoOps, anchors: TrustAnchors, server: Endpoint,
              kem_entropy: bytes, nonce: bytes, now_ms: int):
        require(1 <= cfg.rto_initial_ms <= cfg.rto_max_ms < U32, why="rto")
        require(len(kem_entropy) == KEM_ENTROPY_LEN and len(nonce) == HS_NONCE_LEN,
                why="entropy or nonce length")
        h = object.__new__(cls)
        h.cfg, h.ops, h.server = cfg, ops, server
        ct, ss = ops.kem_encaps(anchors.server_kem_pk, kem_entropy)
        h.sid, h.ks, h.confirm = session_keys(ops, anchors.server_kem_pk, nonce, ct, ss)
        ss = None
        h.keminit = Packet(KEMINIT, hs_version=HS_VERSION, hs_suite=SUITE_V1,
                           hs_nonce=bytes(nonce), kem_ciphertext=ct)
        h.state, h.rto, h.generation, h.retries, h.failures = WAIT, cfg.rto_initial_ms, 0, 0, 0
        acts = [HsAction("SEND", dest=server, packet=h.keminit)]
        h.generation += 1
        acts.append(HsAction("SET_TIMER", ms=h.rto, generation=h.generation))
        return h, acts

    def step(self, ev: Event) -> List[HsAction]:
        if self.state != WAIT:
            raise PqtError(E_STATE, self.state)
        if ev.kind == "PACKET":
            p = ev.packet
            if ev.source != self.server:
                return []                     # only the server's endpoint, port 69
            if p.opcode == KEMREPLY:
                if (p.session_id == self.sid
                        and self.ops.mac_verify(self.ops.kdf(self.ks, L_CONFIRM),
                                                p.session_id, p.tag)):
                    self.state = UP
                    return [HsAction("CANCEL_TIMER"),
                            HsAction("ESTABLISHED", session_id=self.sid)]
                self.failures += 1
                if self.failures >= self.cfg.auth_failure_max:
                    return self._fail(ABORTED, 0)
                return []
            if p.opcode == ERROR:
                return self._fail(ABORTED, p.error_code)
            return []
        if ev.kind == "TIMER":
            if ev.generation != self.generation:
                return []
            if self.retries >= self.cfg.retransmit_max:
                return self._fail(ABANDONED, 0)
            self.retries += 1
            self.rto = min(2 * self.rto, self.cfg.rto_max_ms)
            self.generation += 1
            return [HsAction("SEND", dest=self.server, packet=self.keminit),
                    HsAction("SET_TIMER", ms=self.rto, generation=self.generation)]
        if ev.kind == "CANCEL":
            return self._fail(ABORTED, 0)
        return []                             # MALFORMED and the rest

    def _fail(self, outcome: int, code: int) -> List[HsAction]:
        self.state = DOWN
        self._wipe_secrets()
        return [HsAction("CANCEL_TIMER"), HsAction("FAILED", outcome=outcome, error_code=code)]

    def transfer_keys(self, request: Packet, agreed: Agreed) -> XferKeys:
        require(self.state == UP, E_STATE, "not established")
        return transfer_keys(self.ops, self.ks, request, agreed)

    def _wipe_secrets(self) -> None:
        self.ks = bytes(len(self.ks))
        self.confirm = b""

    def wipe(self) -> None:
        if self.state != WIPED:
            self._wipe_secrets()
            self.state = WIPED


# --- Responder (PQT-AC-06) ----------------------------------------------


@dataclass
class HsRespConfig:
    """pqt_hs_resp_config."""
    table_max: int = 64
    refuse_when_full: int = 0
    session_lifetime_ms: int = 600000


@dataclass
class _Entry:
    sid: bytes
    ks: bytes
    created_ms: int


class HsResponder:

    def __init__(self, cfg: HsRespConfig, ops: CryptoOps, server_pk: bytes,
                 build: BuildParams):
        """pqt_hs_resp_init.  `ops` must be configured with the server's KEM
        secret key; `build` is the build this F3 reports (its info)."""
        require(cfg.table_max >= 1, why="table_max")
        require(1 <= cfg.session_lifetime_ms < (1 << 31), why="session_lifetime_ms")
        require(bool(cfg.refuse_when_full) == build.has(FEATURE_REFUSE_WHEN_FULL),
                why="refuse_when_full differs from the build (PQT-REQ-235)")
        require(build.has(FEATURE_PQ), E_INVALID_ARGUMENT, "F3 needs the PQ feature")
        require(len(server_pk) == KEM_PK_LEN, why="server_pk length")
        self.cfg, self.ops, self.server_pk, self.build = cfg, ops, server_pk, build
        self.slots: List[Optional[_Entry]] = [None] * cfg.table_max
        self.wiped = False

    def _live(self, e: Optional[_Entry], now: int) -> bool:
        return e is not None and (now - e.created_ms) % U32 < self.cfg.session_lifetime_ms

    def _check(self) -> None:
        require(not self.wiped, E_STATE, "wiped")

    def handle(self, now_ms: int, source: Endpoint, keminit: Packet) -> HsAction:
        """KEMREPLY to source, or HsAction("NONE") for a refused KEMINIT."""
        self._check()
        require(keminit is not None and keminit.opcode == KEMINIT, why="not a KEMINIT")
        ss = self.ops.kem_decaps(keminit.kem_ciphertext)
        sid, ks, confirm = session_keys(self.ops, self.server_pk, keminit.hs_nonce,
                                        keminit.kem_ciphertext, ss)
        reply = HsAction("SEND", dest=source,
                         packet=Packet(KEMREPLY, hs_version=HS_VERSION, hs_suite=SUITE_V1,
                                       session_id=sid, tag=confirm))
        if any(self._live(e, now_ms) and e.sid == sid for e in self.slots):
            return reply                      # a retransmission: nothing changes
        for i, e in enumerate(self.slots):    # dead entries with this sid
            if e is not None and e.sid == sid:
                self.slots[i] = None
        free = [i for i, e in enumerate(self.slots) if not self._live(e, now_ms)]
        if free:
            slot = free[0]
        elif self.cfg.refuse_when_full:
            return HsAction("NONE")           # refused, silently (D-F3-4)
        else:
            ages = [(now_ms - e.created_ms) % U32 for e in self.slots]
            slot = ages.index(max(ages))      # oldest; lowest slot on a tie
        self.slots[slot] = _Entry(sid, ks, now_ms)
        return reply

    def lookup(self, now_ms: int, sid: bytes) -> bool:
        self._check()
        return any(self._live(e, now_ms) and e.sid == bytes(sid) for e in self.slots)

    def expire(self, now_ms: int) -> int:
        self._check()
        wiped = 0
        for i, e in enumerate(self.slots):
            if e is not None and not self._live(e, now_ms):
                self.slots[i] = None
                wiped += 1
        return wiped

    def transfer_keys(self, now_ms: int, sid: bytes, request: Packet,
                      agreed: Agreed) -> XferKeys:
        self._check()
        for e in self.slots:
            if self._live(e, now_ms) and e.sid == bytes(sid):
                return transfer_keys(self.ops, e.ks, request, agreed)
        raise PqtError(E_INVALID_ARGUMENT, "sid not live")

    def wipe(self) -> None:
        self.slots = [None] * self.cfg.table_max
        self.wiped = True


def info(build: BuildParams = None) -> ComponentInfo:
    return ComponentInfo("F3", "pqt-handshake", IMPLEMENTATION, build or BuildParams())
