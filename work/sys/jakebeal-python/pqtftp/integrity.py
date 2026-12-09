"""F4: the per-block integrity layer (pqt_integrity.h; 06-design.md D-F4-1..3).

ADATA tag = MAC(Kdata, be16(block) || payload)
AACK tag  = MAC(Kack,  be16(block))
"""

from typing import Optional, Tuple

from .codec import AACK, ACK, ADATA, DATA, Packet
from .common import E_STATE, ComponentInfo, IMPLEMENTATION, PqtError, require
from .crypto import KEY_LEN, CryptoOps
from .handshake import XferKeys

PASS, DROP, ABORT = 1, 2, 3
VERDICT_NAMES = {PASS: "PASS", DROP: "DROP", ABORT: "ABORT"}


class Integ:

    def __init__(self, ops: CryptoOps, keys: XferKeys, auth_failure_max: int):
        require(len(keys.data_key) == KEY_LEN and len(keys.ack_key) == KEY_LEN,
                why="key length")
        self.ops = ops
        self.data_key, self.ack_key = bytes(keys.data_key), bytes(keys.ack_key)
        self.auth_failure_max = auth_failure_max
        self.failures = 0
        self.dead = False                      # after ABORT or wipe

    def _check(self) -> None:
        if self.dead:
            raise PqtError(E_STATE, "aborted or wiped")

    def wrap(self, plain: Packet) -> Packet:
        self._check()
        if plain.opcode == DATA:
            tag = self.ops.mac(self.data_key, plain.block.to_bytes(2, "big") + plain.payload)
            return Packet(ADATA, block=plain.block, payload=plain.payload, tag=tag)
        if plain.opcode == ACK:
            tag = self.ops.mac(self.ack_key, plain.block.to_bytes(2, "big"))
            return Packet(AACK, block=plain.block, tag=tag)
        return plain

    def unwrap(self, received: Packet) -> Tuple[int, Optional[Packet]]:
        """(verdict, plain): plain is the packet F1 sees, on PASS only."""
        self._check()
        op = received.opcode
        blk = received.block.to_bytes(2, "big")
        if op == ADATA:
            if self.ops.mac_verify(self.data_key, blk + received.payload, received.tag):
                return PASS, Packet(DATA, block=received.block, payload=received.payload)
            return self._fail(), None
        if op == AACK:
            if self.ops.mac_verify(self.ack_key, blk, received.tag):
                return PASS, Packet(ACK, block=received.block)
            return self._fail(), None
        if op in (DATA, ACK):                  # forgery or downgrade (PQT-REQ-309)
            return self._fail(), None
        return PASS, received                  # ERROR, OACK, and the rest

    def note_malformed(self) -> int:
        self._check()
        return self._fail()

    def _fail(self) -> int:
        self.failures += 1
        if self.failures >= self.auth_failure_max:
            self.dead = True
            self.wipe()
            return ABORT
        return DROP

    def wipe(self) -> None:
        self.data_key = bytes(KEY_LEN)
        self.ack_key = bytes(KEY_LEN)
        self.dead = True


def info() -> ComponentInfo:
    return ComponentInfo("F4", "pqt-integrity", IMPLEMENTATION)
