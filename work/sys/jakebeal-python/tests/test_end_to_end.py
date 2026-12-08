#!/usr/bin/env python3
"""End to end: the six parts composed, a device updating itself from a server.

The trace corpus judges each part alone; v0.1 has no trace of a whole
composition.  This test runs one, by the driver loop of 07-c-api.md section 8,
over a simulated network on which every packet is encoded and decoded (F2):

  F3 handshake  ->  F1 read with F4 on both ends  ->  F6 install, F5 judging
  the slot read back  ->  boot selection  ->  trial boot  ->  commit

and checks the variants a deployment depends on: an image signed by someone
else is not installed, and a server without the session is refused.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pqtftp import acceptance as f5, codec as f2, handshake as f3, transfer as f1  # noqa: E402
from pqtftp import update as f6  # noqa: E402
from pqtftp.common import COMPLETED, PROFILE_PQ_DEVICE, PROFILE_PQ_SERVER  # noqa: E402
from pqtftp.crypto import RefCrypto  # noqa: E402
from pqtftp.endpoint import PqEndpoint  # noqa: E402

DEVICE, SERVER, SERVER_TID = ("192.0.2.10", 3001), ("192.0.2.1", 69), ("192.0.2.1", 4001)
SK_S, VENDOR_SK, ROGUE_SK = b"S" * 2400, b"V" * 64, b"R" * 64
CLASS = b"pqtftp-dev-a"
LIMITS = f2.Limits(max_payload=1428, max_options=16, pq_enabled=1)


def wire(pkt):
    """Encode, then decode, as the network would carry the packet."""
    err, out = f2.decode(f2.encode(pkt), LIMITS)
    assert err == f2.DEC_OK, f2.DEC_NAMES[err]
    return out


def firmware(version, epoch, size=5000, signer=VENDOR_SK):
    payload = bytes((i * 7) % 251 for i in range(size))
    header = f5.make_header(CLASS, version, epoch, len(payload), RefCrypto().hash(payload))
    return header + payload + RefCrypto.sign(signer, f5.SIG_LABEL + header)


def initial_copies():
    r = f6.Bcr(seq=1, active_slot=0, slot_version=[7, 0], slot_epoch=[3, 0],
               slot_valid=[1, 0], rollback_floor=3)
    return [f6.bcr_encode(r), bytes(f6.BCR_LEN)]


class Device:
    """The device driver: storage, F6, F5, and one transfer at a time."""

    def __init__(self):
        self.ops = RefCrypto()
        self.anchors = f3.TrustAnchors(RefCrypto.kem_public_key(SK_S),
                                       RefCrypto.sig_public_key(VENDOR_SK))
        self.copies = initial_copies()
        self.slots = [bytearray(), bytearray()]
        self.reports = []
        self.rebooted = False
        self.boot()

    def boot(self):
        d = f6.boot_select(*self.copies)
        if d.write_first:
            self.copies[d.write_copy] = d.record
        self.booted = d.boot_slot
        self.agent = f6.UpdateAgent(f6.UpdateConfig(slot_capacity=1 << 20, trial_boots=3))
        self.agent.step(f6.UpdateEvent("START", copy0=self.copies[0], copy1=self.copies[1],
                                       booted_slot=d.boot_slot))

    def agent_step(self, ev):
        """Step F6 and complete its storage actions, as section 8 says."""
        pending = [ev]
        while pending:
            for a in self.agent.step(pending.pop()):
                if a.kind == "WRITE_BCR":
                    self.copies[a.write_copy] = f6.bcr_encode(a.record)
                    pending.append(f6.UpdateEvent("STORAGE_DONE", storage_ok=1))
                elif a.kind == "ERASE_SLOT":
                    self.slots[a.slot] = bytearray()
                    pending.append(f6.UpdateEvent("STORAGE_DONE", storage_ok=1))
                elif a.kind == "WRITE_SLOT":
                    self.slots[a.slot][a.offset:a.offset + len(a.data)] = a.data
                    pending.append(f6.UpdateEvent("STORAGE_DONE", storage_ok=1))
                elif a.kind == "READBACK":          # D-F5-3: judge what was stored
                    rec = self.agent.record()
                    dev = f5.DeviceState(CLASS, rec.slot_version[rec.active_slot],
                                         rec.rollback_floor, 1 << 20)
                    r = f5.judge(self.ops, self.anchors, dev,
                                 [bytes(self.slots[a.slot][:a.length])], 1)
                    pending.append(f6.UpdateEvent("VERDICT", verdict=r))
                elif a.kind == "REPORT":
                    self.reports.append(f6.UST_NAMES[a.status])
                elif a.kind == "REBOOT":
                    self.rebooted = True


class Server:
    def __init__(self, files):
        self.ops = RefCrypto(kem_sk=SK_S)
        self.resp = f3.HsResponder(f3.HsRespConfig(table_max=4, session_lifetime_ms=600000),
                                   self.ops, RefCrypto.kem_public_key(SK_S), PROFILE_PQ_SERVER)
        self.files = files
        self.xfer = None


def run_update(image, session_ok=True):
    """One whole update.  Returns (device, the device transfer's DONE)."""
    dev, srv = Device(), Server({b"fw.bin": image})
    now = 0

    # F3: the handshake, device port to port 69.
    hs, acts = f3.HsInitiator.start(f3.HsConfig(), dev.ops, dev.anchors, SERVER,
                                    b"E" * 32, b"N" * 32, now)
    reply = srv.resp.handle(now, DEVICE, wire(acts[0].packet))
    acts = hs.step(f1.Event("PACKET", now_ms=5, source=SERVER, packet=wire(reply.packet)))
    assert acts[-1].kind == "ESTABLISHED"
    sid = acts[-1].session_id

    # F1 with F4: the device's read.
    xnonce = b"\x42" * 16
    request = f2.Packet(f2.RRQ, filename=b"fw.bin", mode=b"octet", options=[
        (b"blksize", b"1428"), (b"tsize", b"0"),
        (b"pqsid", sid.hex().encode()), (b"pqnonce", xnonce.hex().encode())])
    cfg = f1.XferConfig(role=f1.INITIATOR, direction=f1.READ, pq_required=1,
                        tsize_max=1 << 20)
    device_ep = PqEndpoint(cfg, PROFILE_PQ_DEVICE, dev.ops,
                           keys=lambda agreed: hs.transfer_keys(request, agreed))
    server_cfg = f1.XferConfig(role=f1.RESPONDER, direction=f1.READ)
    inbox = [("server", DEVICE, a) for a in device_ep.start_initiator(SERVER, request, now)]
    done = None
    while inbox:
        to, src, a = inbox.pop(0)
        now += 10
        if to == "server":                        # the server's driver
            if a.kind != "SEND":
                continue
            pkt = wire(a.packet)
            if srv.xfer is None:                  # a request at port 69
                sid_rx = f1.hexval(f2.option_value(pkt, b"pqsid"), 8)
                live = session_ok and sid_rx is not None and srv.resp.lookup(now, sid_rx)
                facts = f1.RequestFacts(file_exists=1, file_permitted=1, resource_protected=1,
                                        session_valid=int(live),
                                        file_size=len(srv.files[pkt.filename]))
                srv.xfer = PqEndpoint(server_cfg, PROFILE_PQ_SERVER, srv.ops,
                                      keys=lambda ag, p=pkt: srv.resp.transfer_keys(
                                          now, ag.session_id, p, ag))
                outs = srv.xfer.handle_request(src, pkt, facts, now)
            else:
                outs = srv.xfer.datagram(now, src, pkt)
            while outs:
                a2 = outs.pop(0)
                if a2.kind == "SEND":
                    inbox.append(("device", SERVER_TID if srv.xfer.machine else SERVER, a2))
                elif a2.kind == "REQUEST_DATA":
                    data = srv.files[b"fw.bin"][(a2.block - 1) * 1428:a2.block * 1428]
                    outs += srv.xfer.step(f1.Event("DATA_READY", now_ms=now, block=a2.block,
                                                   data=data))
        else:                                     # the device's driver
            if a.kind != "SEND":
                continue
            for a2 in device_ep.datagram(now, src, wire(a.packet)):
                if a2.kind == "SEND":
                    inbox.append(("server", DEVICE, a2))
                elif a2.kind == "NEGOTIATED":
                    dev.agent_step(f6.UpdateEvent("INSTALL_BEGIN", image_len=a2.agreed.tsize))
                    dev.offset = 0
                elif a2.kind == "DELIVER":
                    dev.agent_step(f6.UpdateEvent("CHUNK", offset=dev.offset, data=a2.data))
                    dev.offset += len(a2.data)
                elif a2.kind == "DONE":
                    done = a2
                    dev.agent_step(f6.UpdateEvent("INSTALL_END", outcome=a2.outcome))
    # The device's dally timer, which the simulation fires at once.
    if done is None and device_ep.machine.state == f1.DALLY:
        for a2 in device_ep.step(f1.Event("TIMER", now_ms=now + 3000,
                                          generation=device_ep.machine.generation)):
            if a2.kind == "DONE":
                done = a2
                dev.agent_step(f6.UpdateEvent("INSTALL_END", outcome=a2.outcome))
    hs.wipe()
    return dev, done


class EndToEnd(unittest.TestCase):

    def test_update_installs_trials_and_commits(self):
        dev, done = run_update(firmware(version=8, epoch=4))
        self.assertEqual(done.outcome, COMPLETED)
        self.assertEqual(dev.reports, ["INSTALLED_PENDING"])
        self.assertTrue(dev.rebooted)
        # Boot selection spends a trial and boots the new image in slot 1.
        dev.boot()
        self.assertEqual(dev.booted, 1)
        self.assertEqual(dev.agent.state, f6.TRIAL)
        dev.agent_step(f6.UpdateEvent("HEALTH_OK"))
        self.assertEqual(dev.reports[-1], "COMMITTED")
        rec = dev.agent.record()
        self.assertEqual((rec.active_slot, rec.pending_slot, rec.rollback_floor),
                         (1, f6.SLOT_NONE, 4))
        self.assertEqual(rec.slot_valid, [0, 1])       # slot 0's epoch 3 < floor 4
        dev.boot()
        self.assertEqual(dev.booted, 1)

    def test_image_signed_by_another_key_is_not_installed(self):
        dev, done = run_update(firmware(version=8, epoch=4, signer=ROGUE_SK))
        self.assertEqual(done.outcome, COMPLETED)          # the transfer itself was fine
        self.assertEqual(dev.reports, ["REJECTED"])
        dev.boot()
        self.assertEqual(dev.booted, 0)                    # the old image still boots

    def test_image_never_healthy_is_reverted(self):
        dev, _ = run_update(firmware(version=8, epoch=3))
        for _ in range(3):                                 # three trials, never healthy
            dev.boot()
            self.assertEqual(dev.booted, 1)
        dev.boot()
        self.assertEqual(dev.booted, 0)                    # reverted by boot selection

    def test_request_without_live_session_is_refused(self):
        dev, done = run_update(firmware(version=8, epoch=4), session_ok=False)
        self.assertIsNotNone(done)
        self.assertEqual((done.outcome, done.error_code), (2, 2))   # ABORTED, ERROR 2
        dev.boot()
        self.assertEqual(dev.booted, 0)


if __name__ == "__main__":
    unittest.main()
