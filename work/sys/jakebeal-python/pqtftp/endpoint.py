"""One endpoint of a transfer as a driver runs it (07-c-api.md section 8):
the TID check before the machine, and, in an authenticated transfer, F4
between the machine and the network.

This is the composition the trace subjects `endpoint` and `pq_endpoint` drive.
It is not a part; it is the glue every driver has.
"""

from typing import Callable, List, Optional, Union

from .codec import Packet
from .common import BuildParams, Endpoint
from .handshake import XferKeys
from .integrity import ABORT, DROP, Integ
from .transfer import (PROCEED, TID_FOREIGN, Action, Agreed, Event, RequestFacts, Xfer,
                       XferConfig, error_packet, request_decide)
from .crypto import CryptoOps


class PqEndpoint:
    """An F1 machine with F4 keyed from `keys` once the transfer is
    authenticated (agreed.pq is 1).  With keys None it is a base endpoint."""

    def __init__(self, cfg: XferConfig, build: BuildParams, ops: Optional[CryptoOps] = None,
                 keys: Union[XferKeys, Callable[[Agreed], XferKeys], None] = None, auth_failure_max: int = 8):
        self.cfg, self.build, self.ops = cfg, build, ops
        self.keys, self.auth_failure_max = keys, auth_failure_max
        self.machine: Optional[Xfer] = None
        self.integ: Optional[Integ] = None
        self.aborted = False                 # F4 returned ABORT

    # -- starting ------------------------------------------------------------

    def start_initiator(self, server: Endpoint, request: Packet, now_ms: int) -> List[Action]:
        self.machine, acts = Xfer.start_initiator(self.cfg, server, request, now_ms, self.build)
        return self._perform(acts)

    def handle_request(self, source: Endpoint, request: Packet, facts: RequestFacts,
                       now_ms: int) -> List[Action]:
        """Responder: the request decision, then the machine, or the refusal."""
        d = request_decide(request, self.build, facts)
        if d.verdict != PROCEED:
            return [Action("SEND", dest=source, packet=error_packet(d.error_code))]
        if d.agreed.pq:
            self._key(d.agreed)
        self.machine, acts = Xfer.start_responder(self.cfg, source, d.agreed, d.send_oack,
                                                  now_ms, self.build)
        return self._perform(acts)

    # -- stepping ------------------------------------------------------------

    def datagram(self, now_ms: int, source: Endpoint, packet: Optional[Packet],
                 decode_error: int = 0) -> List[Action]:
        """A datagram that decoded (packet) or did not (decode_error)."""
        cls, reply = self.machine.tid_check(source)
        if cls == TID_FOREIGN:
            return [reply]
        if self.integ is not None and not self.aborted:
            if packet is None:
                verdict, plain = self.integ.note_malformed(), None
            else:
                verdict, plain = self.integ.unwrap(packet)
            if verdict == DROP:
                return []
            if verdict == ABORT:
                self.aborted = True
                return self.step(Event("CANCEL", now_ms=now_ms, error_code=2))
            return self.step(Event("PACKET", now_ms=now_ms, source=source, packet=plain))
        if packet is None:
            return self.step(Event("MALFORMED", now_ms=now_ms, source=source,
                                   decode_error=decode_error))
        return self.step(Event("PACKET", now_ms=now_ms, source=source, packet=packet))

    def step(self, ev: Event) -> List[Action]:
        return self._perform(self.machine.step(ev))

    # -- performing actions ----------------------------------------------------

    def _key(self, agreed: Agreed) -> None:
        """Key F4.  `keys` is the transfer's XferKeys, or a function from the
        agreed values to them: F3's transfer_keys, as a real driver calls it."""
        if self.keys is not None and self.integ is None:
            keys = self.keys(agreed) if callable(self.keys) else self.keys
            self.integ = Integ(self.ops, keys, self.auth_failure_max)

    def _perform(self, acts: List[Action]) -> List[Action]:
        """Wrap each SEND once F4 is keyed and has not aborted; key F4 at a
        NEGOTIATED with pq 1, before any later SEND in the list."""
        out = []
        for a in acts:
            if a.kind == "NEGOTIATED" and a.agreed.pq:
                self._key(a.agreed)
            if a.kind == "SEND" and self.integ is not None and not self.aborted:
                a = Action("SEND", dest=a.dest, packet=self.integ.wrap(a.packet))
            out.append(a)
            if a.kind == "DONE" and self.integ is not None and not self.aborted:
                self.integ.wipe()             # PQT-REQ-311: F4's keys at DONE
                self.aborted = True
        return out
