"""F2: the packet and option codec (pqt_codec.h; 06-design.md D-F2-1..4).

Decoding is total and syntactic: every octet string gets a packet or the
first failure met reading it from the front (D-F2-3).  Encoding refuses every
packet whose encoding would not decode back to itself under the most
permissive limits (D-F2-4).
"""

from dataclasses import dataclass, field, replace
from typing import List, Optional, Tuple

from .common import E_INVALID_ARGUMENT, ComponentInfo, IMPLEMENTATION, PqtError, require
from .crypto import HS_NONCE_LEN, KEM_CT_LEN, SID_LEN, TAG_LEN

# Opcodes (PQT-REQ-101).
RRQ, WRQ, DATA, ACK, ERROR, OACK = 1, 2, 3, 4, 5, 6
KEMINIT, KEMREPLY, ADATA, AACK = 0x4B49, 0x4B52, 0x4144, 0x4141
BASE_OPS = {RRQ, WRQ, DATA, ACK, ERROR, OACK}
PQ_OPS = {KEMINIT, KEMREPLY, ADATA, AACK}
OP_NAMES = {RRQ: "RRQ", WRQ: "WRQ", DATA: "DATA", ACK: "ACK", ERROR: "ERROR",
            OACK: "OACK", KEMINIT: "KEMINIT", KEMREPLY: "KEMREPLY",
            ADATA: "ADATA", AACK: "AACK"}
OP_BY_NAME = {v: k for k, v in OP_NAMES.items()}

# ERROR codes (PQT-REQ-105).
ERR_NOT_DEFINED, ERR_FILE_NOT_FOUND, ERR_ACCESS_VIOLATION, ERR_DISK_FULL = 0, 1, 2, 3
ERR_ILLEGAL_OP, ERR_UNKNOWN_TID, ERR_FILE_EXISTS, ERR_NO_SUCH_USER = 4, 5, 6, 7
ERR_OPTION_REFUSED = 8

DEFAULT_BLKSIZE = 512
BLKSIZE_MIN = 8
BLKSIZE_RFC_MAX = 65464
REQUEST_MAX_LEN = 512
OPTIONS_CAP = 16
HS_VERSION = 1
SUITE_V1 = 1
KEMINIT_LEN = 4 + HS_NONCE_LEN + KEM_CT_LEN      # 1124
KEMREPLY_LEN = 4 + SID_LEN + TAG_LEN             # 44
AACK_LEN = 4 + TAG_LEN                           # 36

# Decode failures, in pqt_codec.h's numbering.
DEC_NAMES = ["OK", "EMPTY", "SHORT_HEADER", "UNKNOWN_OPCODE", "REQUEST_TOO_LONG",
             "UNTERMINATED_FILENAME", "EMPTY_FILENAME", "UNTERMINATED_MODE",
             "INCOMPLETE_OPTION", "EMPTY_OPTION_NAME", "DUPLICATE_OPTION",
             "TOO_MANY_OPTIONS", "PAYLOAD_TOO_LONG", "BAD_LENGTH",
             "UNTERMINATED_MESSAGE", "TRAILING_BYTES", "BAD_HS_VERSION", "EMPTY_OACK"]
(DEC_OK, DEC_EMPTY, DEC_SHORT_HEADER, DEC_UNKNOWN_OPCODE, DEC_REQUEST_TOO_LONG,
 DEC_UNTERMINATED_FILENAME, DEC_EMPTY_FILENAME, DEC_UNTERMINATED_MODE,
 DEC_INCOMPLETE_OPTION, DEC_EMPTY_OPTION_NAME, DEC_DUPLICATE_OPTION,
 DEC_TOO_MANY_OPTIONS, DEC_PAYLOAD_TOO_LONG, DEC_BAD_LENGTH,
 DEC_UNTERMINATED_MESSAGE, DEC_TRAILING_BYTES, DEC_BAD_HS_VERSION,
 DEC_EMPTY_OACK) = range(18)

Option = Tuple[bytes, bytes]


@dataclass
class Packet:
    """pqt_packet: a flat record; only the fields of the opcode are meaningful."""
    opcode: int
    filename: bytes = b""
    mode: bytes = b""
    options: List[Option] = field(default_factory=list)
    block: int = 0
    payload: bytes = b""
    tag: bytes = b""              # ADATA, AACK tag; KEMREPLY confirm
    error_code: int = 0
    error_message: bytes = b""
    hs_version: int = 0
    hs_suite: int = 0
    hs_nonce: bytes = b""
    kem_ciphertext: bytes = b""
    session_id: bytes = b""

    def copy(self) -> "Packet":
        return replace(self, options=list(self.options))


def make_error(code: int, message: str = "") -> Packet:
    return Packet(ERROR, error_code=code, error_message=message.encode("ascii"))


def lower(b: bytes) -> bytes:
    return bytes(c + 32 if 0x41 <= c <= 0x5A else c for c in b)


def option_find(pkt: Packet, name: bytes) -> Optional[int]:
    """pqt_option_find: the index of the option named `name`, ignoring ASCII
    case, or None when absent."""
    n = lower(name)
    for i, (k, _) in enumerate(pkt.options):
        if lower(k) == n:
            return i
    return None


def option_value(pkt: Packet, name: bytes) -> Optional[bytes]:
    i = option_find(pkt, name)
    return None if i is None else pkt.options[i][1]


@dataclass
class Limits:
    """pqt_codec_limits."""
    max_payload: int = DEFAULT_BLKSIZE
    max_options: int = OPTIONS_CAP
    pq_enabled: int = 0


PERMISSIVE = Limits(max_payload=BLKSIZE_RFC_MAX, max_options=OPTIONS_CAP, pq_enabled=1)


class _Fail(Exception):
    def __init__(self, err: int):
        self.err = err


def _options(d: bytes, pos: int, max_options: int) -> List[Option]:
    """The option list, pair by pair to the end of the datagram (D-F2-3)."""
    opts: List[Option] = []
    seen = set()
    while pos < len(d):
        if len(opts) == max_options:
            raise _Fail(DEC_TOO_MANY_OPTIONS)
        z = d.find(b"\0", pos)
        if z < 0:
            raise _Fail(DEC_INCOMPLETE_OPTION)
        name = d[pos:z]
        if not name:
            raise _Fail(DEC_EMPTY_OPTION_NAME)
        if lower(name) in seen:
            raise _Fail(DEC_DUPLICATE_OPTION)
        seen.add(lower(name))
        pos = z + 1
        z = d.find(b"\0", pos)
        if z < 0:
            raise _Fail(DEC_INCOMPLETE_OPTION)
        opts.append((name, d[pos:z]))
        pos = z + 1
    return opts


def decode(datagram: bytes, limits: Limits) -> Tuple[int, Optional[Packet]]:
    """pqt_decode: (DEC_OK, packet) or (first failure, None)."""
    try:
        return DEC_OK, _decode(bytes(datagram), limits)
    except _Fail as f:
        return f.err, None


def _decode(d: bytes, lim: Limits) -> Packet:
    n = len(d)
    if n == 0:
        raise _Fail(DEC_EMPTY)
    if n == 1:
        raise _Fail(DEC_SHORT_HEADER)
    op = int.from_bytes(d[0:2], "big")
    if not (op in BASE_OPS or (lim.pq_enabled and op in PQ_OPS)):
        raise _Fail(DEC_UNKNOWN_OPCODE)

    if op in (RRQ, WRQ):
        if n > REQUEST_MAX_LEN:
            raise _Fail(DEC_REQUEST_TOO_LONG)
        z = d.find(b"\0", 2)
        if z < 0:
            raise _Fail(DEC_UNTERMINATED_FILENAME)
        filename = d[2:z]
        if not filename:
            raise _Fail(DEC_EMPTY_FILENAME)
        z2 = d.find(b"\0", z + 1)
        if z2 < 0:
            raise _Fail(DEC_UNTERMINATED_MODE)
        mode = d[z + 1:z2]
        return Packet(op, filename=filename, mode=mode,
                      options=_options(d, z2 + 1, lim.max_options))
    if op in (DATA, ACK, ERROR, KEMINIT, KEMREPLY, ADATA, AACK) and n < 4:
        raise _Fail(DEC_SHORT_HEADER)
    block = int.from_bytes(d[2:4], "big")
    if op == DATA:
        if n - 4 > lim.max_payload:
            raise _Fail(DEC_PAYLOAD_TOO_LONG)
        return Packet(DATA, block=block, payload=d[4:])
    if op == ACK:
        if n > 4:
            raise _Fail(DEC_BAD_LENGTH)
        return Packet(ACK, block=block)
    if op == ERROR:
        z = d.find(b"\0", 4)
        if z < 0:
            raise _Fail(DEC_UNTERMINATED_MESSAGE)
        if z != n - 1:
            raise _Fail(DEC_TRAILING_BYTES)
        return Packet(ERROR, error_code=block, error_message=d[4:z])
    if op == OACK:
        if n == 2:
            raise _Fail(DEC_EMPTY_OACK)
        return Packet(OACK, options=_options(d, 2, lim.max_options))
    if op in (KEMINIT, KEMREPLY):
        if d[2] != HS_VERSION or d[3] != SUITE_V1:
            raise _Fail(DEC_BAD_HS_VERSION)
        if n != (KEMINIT_LEN if op == KEMINIT else KEMREPLY_LEN):
            raise _Fail(DEC_BAD_LENGTH)
        if op == KEMINIT:
            return Packet(KEMINIT, hs_version=d[2], hs_suite=d[3],
                          hs_nonce=d[4:4 + HS_NONCE_LEN],
                          kem_ciphertext=d[4 + HS_NONCE_LEN:])
        return Packet(KEMREPLY, hs_version=d[2], hs_suite=d[3],
                      session_id=d[4:4 + SID_LEN], tag=d[4 + SID_LEN:])
    if op == ADATA:
        if n < AACK_LEN:
            raise _Fail(DEC_BAD_LENGTH)
        if n - AACK_LEN > lim.max_payload:
            raise _Fail(DEC_PAYLOAD_TOO_LONG)
        return Packet(ADATA, block=block, payload=d[4:n - TAG_LEN], tag=d[n - TAG_LEN:])
    # AACK
    if n != AACK_LEN:
        raise _Fail(DEC_BAD_LENGTH)
    return Packet(AACK, block=block, tag=d[4:])


def _no_zero(*bs: bytes) -> bool:
    return all(b"\0" not in b for b in bs)


def _options_ok(opts: List[Option]) -> bool:
    if len(opts) > OPTIONS_CAP:
        return False
    names = [lower(k) for k, _ in opts]
    return (all(names) and len(set(names)) == len(names)
            and all(_no_zero(k, v) for k, v in opts))


def _u16(x: int) -> bool:
    return 0 <= x <= 0xFFFF


def encode(pkt: Packet) -> bytes:
    """pqt_encode.  Raises E_INVALID_ARGUMENT for every packet that would not
    decode back to itself under the most permissive limits (D-F2-4)."""
    op = pkt.opcode
    bad = lambda why: PqtError(E_INVALID_ARGUMENT, why)
    if op in (RRQ, WRQ):
        if not pkt.filename or not _no_zero(pkt.filename, pkt.mode):
            raise bad("filename or mode")
        if not _options_ok(pkt.options):
            raise bad("options")
        out = op.to_bytes(2, "big") + pkt.filename + b"\0" + pkt.mode + b"\0"
        out += b"".join(k + b"\0" + v + b"\0" for k, v in pkt.options)
        if len(out) > REQUEST_MAX_LEN:
            raise bad("request over 512 octets")
        return out
    if op in (DATA, ADATA, ACK, AACK):
        require(_u16(pkt.block), why="block")
        head = op.to_bytes(2, "big") + pkt.block.to_bytes(2, "big")
        if op in (DATA, ADATA) and len(pkt.payload) > BLKSIZE_RFC_MAX:
            raise bad("payload")
        if op in (ADATA, AACK) and len(pkt.tag) != TAG_LEN:
            raise bad("tag length")
        return head + {DATA: pkt.payload, ACK: b"", ADATA: pkt.payload + pkt.tag,
                       AACK: pkt.tag}[op]
    if op == ERROR:
        if not 0 <= pkt.error_code <= 8 or not _no_zero(pkt.error_message):
            raise bad("error code or message")
        return (op.to_bytes(2, "big") + pkt.error_code.to_bytes(2, "big")
                + pkt.error_message + b"\0")
    if op == OACK:
        if not pkt.options or not _options_ok(pkt.options):
            raise bad("options")
        return op.to_bytes(2, "big") + b"".join(k + b"\0" + v + b"\0"
                                               for k, v in pkt.options)
    if op in (KEMINIT, KEMREPLY):
        if pkt.hs_version != HS_VERSION or pkt.hs_suite != SUITE_V1:
            raise bad("handshake version or suite")
        head = op.to_bytes(2, "big") + bytes([pkt.hs_version, pkt.hs_suite])
        if op == KEMINIT:
            if len(pkt.hs_nonce) != HS_NONCE_LEN or len(pkt.kem_ciphertext) != KEM_CT_LEN:
                raise bad("KEMINIT field length")
            return head + pkt.hs_nonce + pkt.kem_ciphertext
        if len(pkt.session_id) != SID_LEN or len(pkt.tag) != TAG_LEN:
            raise bad("KEMREPLY field length")
        return head + pkt.session_id + pkt.tag
    raise bad("unknown opcode")


def info() -> ComponentInfo:
    return ComponentInfo("F2", "pqt-codec", IMPLEMENTATION)
