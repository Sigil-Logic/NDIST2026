"""F5: the firmware acceptance policy (pqt_acceptance.h; 06-design.md D-F5-1..3).

The judgment streams.  It keeps the 68-octet header, a running hash of the
payload, and the octets after the payload that may turn out to be the
signature, and it stops absorbing, keeping only a count, once image_max is
passed (PQT-REQ-506).  So the verdict is the same however the image is split.
"""

from dataclasses import dataclass
from typing import Optional

from .common import E_STATE, ComponentInfo, IMPLEMENTATION, PqtError
from .crypto import HASH_LEN, SIG_LEN, CryptoOps
from .handshake import TrustAnchors

MAGIC = b"PQFW"
FORMAT_V1 = 1
SUITE_V1 = 1
HEADER_LEN = 68
CLASS_LEN = 16
SIG_LABEL = b"PQT-v1 firmware"

VERDICTS = ["ACCEPT", "INCOMPLETE", "TOO_LARGE", "MALFORMED", "BAD_SIGNATURE",
            "DIGEST_MISMATCH", "WRONG_DEVICE", "ROLLBACK", "NOT_NEWER"]
(ACCEPT, REJ_INCOMPLETE, REJ_TOO_LARGE, REJ_MALFORMED, REJ_BAD_SIGNATURE,
 REJ_DIGEST_MISMATCH, REJ_WRONG_DEVICE, REJ_ROLLBACK, REJ_NOT_NEWER) = range(9)


@dataclass
class FwHeader:
    """pqt_fw_header."""
    format: int = 0
    sig_suite: int = 0
    device_class: bytes = bytes(CLASS_LEN)
    version: int = 0
    security_epoch: int = 0
    payload_len: int = 0
    payload_digest: bytes = bytes(HASH_LEN)


@dataclass
class DeviceState:
    """pqt_device_state."""
    device_class: bytes = bytes(CLASS_LEN)
    active_version: int = 0
    rollback_floor: int = 0
    image_max: int = 0


@dataclass
class AcceptResult:
    """pqt_accept_result."""
    verdict: int
    header_valid: int = 0
    header: FwHeader = None


def make_header(device_class: bytes, version: int, epoch: int, payload_len: int,
                digest: bytes, magic: bytes = MAGIC, fmt: int = FORMAT_V1,
                suite: int = SUITE_V1, reserved: int = 0) -> bytes:
    """The 68 header octets of D-F5-1."""
    return (magic + bytes([fmt, suite]) + reserved.to_bytes(2, "big")
            + device_class.ljust(CLASS_LEN, b"\0")[:CLASS_LEN]
            + version.to_bytes(4, "big") + epoch.to_bytes(4, "big")
            + payload_len.to_bytes(4, "big") + digest)


def parse_header(h: bytes) -> FwHeader:
    return FwHeader(format=h[4], sig_suite=h[5], device_class=h[8:24],
                    version=int.from_bytes(h[24:28], "big"),
                    security_epoch=int.from_bytes(h[28:32], "big"),
                    payload_len=int.from_bytes(h[32:36], "big"), payload_digest=h[36:68])


class Accept:

    def __init__(self, ops: CryptoOps, anchors: TrustAnchors, device: DeviceState):
        """pqt_accept_begin."""
        self.ops, self.anchors, self.device = ops, anchors, device
        self.total = 0                      # octets offered, all of them
        self.header = b""
        self.payload_len: Optional[int] = None
        self.hash = ops.hash_init()
        self.trailer = bytearray()          # octets after the payload, at most SIG_LEN
        self.finished = False

    def absorb(self, chunk: bytes) -> None:
        if self.finished:
            raise PqtError(E_STATE, "finished")
        chunk = bytes(chunk)
        start = self.total
        self.total += len(chunk)
        if start >= self.device.image_max:
            return                          # past image_max: count only
        chunk = chunk[:self.device.image_max - start]
        pos = start
        if pos < HEADER_LEN:
            take = chunk[:HEADER_LEN - pos]
            self.header += take
            chunk, pos = chunk[len(take):], pos + len(take)
            if len(self.header) == HEADER_LEN:
                self.payload_len = int.from_bytes(self.header[32:36], "big")
        if not chunk:
            return
        end_payload = HEADER_LEN + self.payload_len
        if pos < end_payload:
            take = chunk[:end_payload - pos]
            self.hash.update(take)
            chunk = chunk[len(take):]
        room = SIG_LEN - len(self.trailer)
        self.trailer += chunk[:max(room, 0)]

    def finish(self, transfer_completed: int) -> AcceptResult:
        if self.finished:
            raise PqtError(E_STATE, "finished")
        self.finished = True
        if not transfer_completed:
            return AcceptResult(REJ_INCOMPLETE)
        if self.total > self.device.image_max:
            return AcceptResult(REJ_TOO_LARGE)
        h = self.header
        if (len(h) < HEADER_LEN or h[0:4] != MAGIC or h[4] != FORMAT_V1
                or h[5] != SUITE_V1 or h[6:8] != b"\0\0"
                or self.total != HEADER_LEN + self.payload_len + SIG_LEN):  # Python ints: no wrap
            return AcceptResult(REJ_MALFORMED)
        if not self.ops.sig_verify(self.anchors.vendor_sig_vk, SIG_LABEL + h,
                                   bytes(self.trailer)):
            return AcceptResult(REJ_BAD_SIGNATURE)
        hdr = parse_header(h)
        ok = lambda v: AcceptResult(v, 1, hdr)
        if self.hash.digest() != hdr.payload_digest:
            return ok(REJ_DIGEST_MISMATCH)
        if hdr.device_class != self.device.device_class.ljust(CLASS_LEN, b"\0"):
            return ok(REJ_WRONG_DEVICE)
        if hdr.security_epoch < self.device.rollback_floor:
            return ok(REJ_ROLLBACK)
        if hdr.version <= self.device.active_version:
            return ok(REJ_NOT_NEWER)
        return ok(ACCEPT)


def judge(ops: CryptoOps, anchors: TrustAnchors, device: DeviceState, chunks,
          transfer_completed: int) -> AcceptResult:
    a = Accept(ops, anchors, device)
    for c in chunks:
        a.absorb(c)
    return a.finish(transfer_completed)


def info() -> ComponentInfo:
    return ComponentInfo("F5", "pqt-acceptance", IMPLEMENTATION)
