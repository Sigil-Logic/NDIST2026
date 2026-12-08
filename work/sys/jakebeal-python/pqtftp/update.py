"""F6: the boot control record, boot selection, and the update agent
(pqt_update.h; 06-design.md D-F6-1..3)."""

import zlib
from dataclasses import dataclass, field, replace
from typing import List, Optional, Tuple

from .acceptance import ACCEPT, AcceptResult
from .common import (COMPLETED, E_INVALID_ARGUMENT, E_STATE, U32, ComponentInfo,
                     IMPLEMENTATION, PqtError, require)

BCR_LEN = 36
SLOT_NONE = 0xFF
SEQ_MAX = U32 - 1


@dataclass
class Bcr:
    """pqt_bcr."""
    seq: int = 0
    active_slot: int = 0
    pending_slot: int = SLOT_NONE
    trials_left: int = 0
    slot_version: List[int] = field(default_factory=lambda: [0, 0])
    slot_epoch: List[int] = field(default_factory=lambda: [0, 0])
    slot_valid: List[int] = field(default_factory=lambda: [0, 0])
    rollback_floor: int = 0
    reserved: int = 0
    reserved2: int = 0

    def copy(self) -> "Bcr":
        return replace(self, slot_version=list(self.slot_version),
                       slot_epoch=list(self.slot_epoch), slot_valid=list(self.slot_valid))

    def slot_ok(self, s: int) -> bool:
        """Valid, with epoch at or above the floor."""
        return bool(self.slot_valid[s]) and self.slot_epoch[s] >= self.rollback_floor

    def clear_pending(self) -> None:
        """D-F6-2: pending cleared, its slot marked invalid; version and
        epoch left as they were."""
        if self.pending_slot != SLOT_NONE:
            self.slot_valid[self.pending_slot] = 0
        self.pending_slot, self.trials_left = SLOT_NONE, 0


def crc32(b: bytes) -> int:
    return zlib.crc32(b) & 0xFFFFFFFF      # CRC-32/ISO-HDLC


def bcr_encode(r: Bcr) -> bytes:
    body = (r.seq.to_bytes(4, "big")
            + bytes([r.active_slot, r.pending_slot, r.trials_left, r.reserved])
            + b"".join(v.to_bytes(4, "big") for v in r.slot_version)
            + b"".join(e.to_bytes(4, "big") for e in r.slot_epoch)
            + bytes(r.slot_valid) + r.reserved2.to_bytes(2, "big")
            + r.rollback_floor.to_bytes(4, "big"))
    assert len(body) == 32
    return body + crc32(body).to_bytes(4, "big")


def bcr_decode(b: bytes) -> Tuple[Bcr, int]:
    """(record, valid); the record is zeroed when invalid (D-F6-1)."""
    b = bytes(b)
    require(len(b) == BCR_LEN, why="length")
    be = lambda i: int.from_bytes(b[i:i + 4], "big")
    r = Bcr(seq=be(0), active_slot=b[4], pending_slot=b[5], trials_left=b[6],
            reserved=b[7], slot_version=[be(8), be(12)], slot_epoch=[be(16), be(20)],
            slot_valid=[b[24], b[25]], reserved2=int.from_bytes(b[26:28], "big"),
            rollback_floor=be(28))
    valid = (crc32(b[:32]) == be(32)
             and r.active_slot in (0, 1)
             and r.pending_slot in (0, 1, SLOT_NONE)
             and r.pending_slot != r.active_slot
             and (r.pending_slot != SLOT_NONE or r.trials_left == 0)
             and all(v in (0, 1) for v in r.slot_valid)
             and r.reserved == 0 and r.reserved2 == 0)
    return (r, 1) if valid else (Bcr(pending_slot=0), 0)   # zeroed


def current(copy0: bytes, copy1: bytes) -> Tuple[Optional[Bcr], int]:
    """The current record and the copy holding it: the valid copy with the
    greater seq, copy 0 on a tie.  (None, 0) when neither is valid."""
    r0, v0 = bcr_decode(copy0)
    r1, v1 = bcr_decode(copy1)
    if v0 and (not v1 or r0.seq >= r1.seq):
        return r0, 0
    if v1:
        return r1, 1
    return None, 0


# --- Boot selection (D-F6-2) --------------------------------------------


@dataclass
class BootDecision:
    boot_slot: int
    write_first: int = 0
    write_copy: int = 0
    record: bytes = bytes(BCR_LEN)


def boot_select(copy0: bytes, copy1: bytes) -> BootDecision:
    rec, which = current(copy0, copy1)
    if rec is None:
        return BootDecision(SLOT_NONE)                                   # 1
    other = 1 - which
    d = BootDecision(SLOT_NONE)
    p = rec.pending_slot
    if p != SLOT_NONE:
        if rec.slot_ok(p) and rec.trials_left > 0 and rec.seq < U32 - 2:  # 2
            w = rec.copy()
            w.seq, w.trials_left = rec.seq + 1, rec.trials_left - 1
            return BootDecision(p, 1, other, bcr_encode(w))
        if rec.seq < SEQ_MAX:                                            # 3
            rec = rec.copy()
            rec.seq += 1
            rec.clear_pending()
            d = BootDecision(SLOT_NONE, 1, other, bcr_encode(rec))
    if rec.slot_ok(rec.active_slot):                                     # 4
        d.boot_slot = rec.active_slot
    return d                                                             # 5


def chosen_slot(rec: Bcr) -> int:
    """The slot boot selection chose, read back from the record it left
    (D-F6-3)."""
    p = rec.pending_slot
    if p != SLOT_NONE and rec.slot_ok(p) and rec.seq < SEQ_MAX:
        return p
    if rec.slot_ok(rec.active_slot):
        return rec.active_slot
    return SLOT_NONE


# --- The update agent (D-F6-3) ------------------------------------------

UST_NAMES = {1: "INSTALLED_PENDING", 2: "COMMITTED", 3: "REJECTED", 4: "TRANSFER_FAILED",
             5: "STORAGE_FAILED", 6: "TOO_LARGE", 7: "BUSY_IN_TRIAL"}
(UST_INSTALLED_PENDING, UST_COMMITTED, UST_REJECTED, UST_TRANSFER_FAILED,
 UST_STORAGE_FAILED, UST_TOO_LARGE, UST_BUSY_IN_TRIAL) = range(1, 8)


@dataclass
class UpdateConfig:
    slot_capacity: int = 0
    trial_boots: int = 3


@dataclass
class UpdateEvent:
    """pqt_update_event.  kind: START, HEALTH_OK, INSTALL_BEGIN, CHUNK,
    INSTALL_END, VERDICT, STORAGE_DONE, CANCEL."""
    kind: str
    booted_slot: int = 0
    storage_ok: int = 0
    outcome: int = 0
    copy0: bytes = bytes(BCR_LEN)
    copy1: bytes = bytes(BCR_LEN)
    image_len: int = 0
    offset: int = 0
    data: bytes = b""
    verdict: Optional[AcceptResult] = None


@dataclass
class UpdateAction:
    """pqt_update_action.  kind: WRITE_BCR, ERASE_SLOT, WRITE_SLOT,
    READBACK, REBOOT, REPORT."""
    kind: str
    slot: int = 0
    write_copy: int = 0
    record: Optional[Bcr] = None
    offset: int = 0
    length: int = 0
    data: bytes = b""
    status: int = 0
    reason: int = 0


(NEW, IDLE, TRIAL, INVALIDATING, ERASING, RECEIVING, WRITING, VERIFYING, MARKING,
 REBOOTING, COMMITTING) = ("NEW", "IDLE", "TRIAL", "INVALIDATING", "ERASING", "RECEIVING",
                           "WRITING", "VERIFYING", "MARKING", "REBOOTING", "COMMITTING")
_STORAGE_STATES = (INVALIDATING, ERASING, WRITING, VERIFYING, MARKING)


class UpdateAgent:

    def __init__(self, cfg: UpdateConfig):
        self.cfg = cfg
        self.state = NEW
        self.rec: Optional[Bcr] = None       # the current record
        self.copy = 0                        # the copy holding it
        self.pending_write: Optional[Tuple[Bcr, int]] = None
        self.target = 0
        self.written = 0

    def record(self) -> Bcr:
        require(self.rec is not None, E_STATE, "not started")
        return self.rec.copy()

    def _write_bcr(self, new: Bcr) -> UpdateAction:
        require(self.rec.seq < SEQ_MAX, E_STATE, "seq would wrap")
        new.seq = self.rec.seq + 1
        self.pending_write = (new, 1 - self.copy)
        return UpdateAction("WRITE_BCR", write_copy=1 - self.copy, record=new)

    def _report(self, status: int, reason: int = 0) -> UpdateAction:
        return UpdateAction("REPORT", status=status, reason=reason)

    def step(self, ev: UpdateEvent) -> List[UpdateAction]:
        s, k = self.state, ev.kind
        if k == "START":
            require(s == NEW, E_STATE, "already started")
            rec, which = current(ev.copy0, ev.copy1)
            require(rec is not None, why="no valid copy")
            chosen = chosen_slot(rec)
            require(chosen != SLOT_NONE and ev.booted_slot == chosen,
                    why="booted_slot is not the slot boot selection chose")
            self.rec, self.copy = rec, which
            self.state = TRIAL if ev.booted_slot == rec.pending_slot else IDLE
            return []
        require(s != NEW, E_STATE, "not started")

        if k == "STORAGE_DONE":
            require(s in _STORAGE_STATES or s == COMMITTING, E_STATE, "no storage action")
            if not ev.storage_ok:
                self.pending_write = None
                self.state = TRIAL if s == COMMITTING else IDLE
                return [self._report(UST_STORAGE_FAILED)]
            require(s != VERIFYING, E_STATE, "READBACK completes with VERDICT")
            if self.pending_write is not None:
                self.rec, self.copy = self.pending_write
                self.rec = self.rec.copy()
                self.pending_write = None
            if s == INVALIDATING:
                self.state = ERASING
                return [UpdateAction("ERASE_SLOT", slot=self.target)]
            if s in (ERASING, WRITING):
                self.state = RECEIVING
                return []
            if s == MARKING:
                self.state = REBOOTING
                return [self._report(UST_INSTALLED_PENDING), UpdateAction("REBOOT")]
            self.state = IDLE                                         # COMMITTING
            return [self._report(UST_COMMITTED)]

        if k == "INSTALL_BEGIN":
            if s == TRIAL:
                return [self._report(UST_BUSY_IN_TRIAL)]
            require(s == IDLE, E_STATE, "install in progress")
            if ev.image_len > self.cfg.slot_capacity:
                return [self._report(UST_TOO_LARGE)]
            target = 1 - self.rec.active_slot
            new = self.rec.copy()
            new.slot_valid[target] = 0
            new.slot_version[target] = 0
            new.slot_epoch[target] = 0
            new.pending_slot, new.trials_left = SLOT_NONE, 0
            act = self._write_bcr(new)
            self.target, self.written, self.state = target, 0, INVALIDATING
            return [act]

        if k == "CHUNK":
            if s in (IDLE, TRIAL):
                return []
            require(s == RECEIVING, E_STATE, "not receiving")
            require(ev.offset == self.written, why="offset not contiguous")
            if not ev.data:
                return []
            if len(ev.data) > self.cfg.slot_capacity - ev.offset:
                self.state = IDLE
                return [self._report(UST_TOO_LARGE)]
            self.written += len(ev.data)
            self.state = WRITING
            return [UpdateAction("WRITE_SLOT", slot=self.target, offset=ev.offset,
                                 data=ev.data)]

        if k == "INSTALL_END":
            if s in (IDLE, TRIAL):
                return []
            require(s == RECEIVING, E_STATE, "not receiving")
            if ev.outcome != COMPLETED:
                self.state = IDLE
                return [self._report(UST_TRANSFER_FAILED)]
            self.state = VERIFYING
            return [UpdateAction("READBACK", slot=self.target, length=self.written)]

        if k == "CANCEL":
            if s in (IDLE, TRIAL):
                return []
            require(s == RECEIVING, E_STATE, "not receiving")
            self.state = IDLE
            return [self._report(UST_TRANSFER_FAILED)]

        if k == "VERDICT":
            require(s == VERIFYING, E_STATE, "not verifying")
            v = ev.verdict
            if v.verdict != ACCEPT:
                self.state = IDLE
                return [self._report(UST_REJECTED, v.verdict)]
            new = self.rec.copy()
            t = self.target
            new.slot_valid[t] = 1
            new.slot_version[t] = v.header.version
            new.slot_epoch[t] = v.header.security_epoch
            new.pending_slot, new.trials_left = t, self.cfg.trial_boots
            act = self._write_bcr(new)
            self.state = MARKING
            return [act]

        if k == "HEALTH_OK":
            if s == IDLE:
                return []
            require(s == TRIAL, E_STATE, "not on trial")
            new = self.rec.copy()
            a = new.pending_slot
            new.active_slot = a
            new.pending_slot, new.trials_left = SLOT_NONE, 0
            new.rollback_floor = max(new.rollback_floor, new.slot_epoch[a])
            o = 1 - a
            if new.slot_epoch[o] < new.rollback_floor:
                new.slot_valid[o] = 0
            act = self._write_bcr(new)
            self.state = COMMITTING
            return [act]

        raise PqtError(E_INVALID_ARGUMENT, f"event {k}")


def info() -> ComponentInfo:
    return ComponentInfo("F6", "pqt-update", IMPLEMENTATION)
