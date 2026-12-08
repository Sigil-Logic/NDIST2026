//! End to end: the six parts composed, a device updating itself from a
//! server.
//!
//! The trace corpus judges each part alone; v0.1 has no trace of a whole
//! composition.  These tests run one, by the driver loop of 07-c-api.md §8,
//! over a simulated network on which every packet is encoded and decoded (F2):
//!
//! F3 handshake → F1 read with F4 on both ends → F6 install, F5 judging the
//! slot read back → boot selection → trial boot → commit.

use std::collections::VecDeque;
use std::rc::Rc;

use pqtftp::acceptance::{self as f5, DeviceState};
use pqtftp::codec::{self as f2, Limits, Packet};
use pqtftp::common::{Endpoint, Outcome, PROFILE_PQ_DEVICE, PROFILE_PQ_SERVER};
use pqtftp::crypto::{CryptoOps, RefCrypto};
use pqtftp::endpoint::{KeySource, PqEndpoint};
use pqtftp::handshake::{HsAction, HsConfig, HsInitiator, HsRespConfig, HsResponder, TrustAnchors};
use pqtftp::transfer::{self as f1, Action, Direction, Event, EventKind, RequestFacts, Role, State, XferConfig};
use pqtftp::update::{self as f6, AgentState, Bcr, Copy36, Status, UpdateAction, UpdateAgent, UpdateConfig, UpdateEvent};

const SK_S: [u8; 2400] = [b'S'; 2400];
const VENDOR_SK: [u8; 64] = [b'V'; 64];
const ROGUE_SK: [u8; 64] = [b'R'; 64];
const CLASS: &[u8] = b"pqtftp-dev-a";
const LIMITS: Limits = Limits { max_payload: 1428, max_options: 16, pq_enabled: true };

fn device_ep() -> Endpoint {
    Endpoint::new("192.0.2.10", 3001)
}
fn server_ep() -> Endpoint {
    Endpoint::new("192.0.2.1", 69)
}
fn server_tid() -> Endpoint {
    Endpoint::new("192.0.2.1", 4001)
}

/// Encode, then decode, as the network would carry the packet.
fn wire(p: &Packet) -> Packet {
    f2::decode(&f2::encode(p).expect("encodable"), &LIMITS).expect("decodable")
}

fn firmware(version: u32, epoch: u32, signer: &[u8]) -> Vec<u8> {
    let payload: Vec<u8> = (0..5000u32).map(|i| ((i * 7) % 251) as u8).collect();
    let header = f5::make_header(CLASS, version, epoch, payload.len() as u32, &RefCrypto::new().hash(&payload));
    let mut msg = f5::SIG_LABEL.to_vec();
    msg.extend_from_slice(&header);
    let mut img = header;
    img.extend(payload);
    img.extend(RefCrypto::sign(signer, &msg));
    img
}

/// The device driver: storage, F6, and F5.
struct Device {
    ops: Rc<dyn CryptoOps>,
    anchors: TrustAnchors,
    copies: [Copy36; 2],
    slots: [Vec<u8>; 2],
    reports: Vec<Status>,
    rebooted: bool,
    booted: u8,
    agent: UpdateAgent,
    offset: u32,
}

impl Device {
    fn new() -> Device {
        let r = Bcr {
            seq: 1,
            active_slot: 0,
            pending_slot: f6::SLOT_NONE,
            slot_version: [7, 0],
            slot_epoch: [3, 0],
            slot_valid: [1, 0],
            rollback_floor: 3,
            ..Bcr::default()
        };
        let mut d = Device {
            ops: Rc::new(RefCrypto::new()),
            anchors: TrustAnchors {
                server_kem_pk: RefCrypto::kem_public_key(&SK_S),
                vendor_sig_vk: RefCrypto::sig_public_key(&VENDOR_SK),
            },
            copies: [f6::bcr_encode(&r), [0; f6::BCR_LEN]],
            slots: [Vec::new(), Vec::new()],
            reports: Vec::new(),
            rebooted: false,
            booted: f6::SLOT_NONE,
            agent: UpdateAgent::new(&UpdateConfig { slot_capacity: 1 << 20, trial_boots: 3 }),
            offset: 0,
        };
        d.boot();
        d
    }

    /// The bootloader's boot selection, then the agent's START.
    fn boot(&mut self) {
        let d = f6::boot_select(&self.copies[0], &self.copies[1]);
        if d.write_first {
            self.copies[d.write_copy as usize] = d.record;
        }
        self.booted = d.boot_slot;
        self.agent = UpdateAgent::new(&UpdateConfig { slot_capacity: 1 << 20, trial_boots: 3 });
        if d.boot_slot != f6::SLOT_NONE {
            self.agent
                .step::<Vec<u8>>(UpdateEvent::Start { copy0: self.copies[0], copy1: self.copies[1], booted_slot: d.boot_slot })
                .expect("START");
        }
    }

    /// Step F6 and complete its storage actions, as §8 says.
    fn agent_step(&mut self, ev: UpdateEvent<Vec<u8>>) {
        let mut pending = vec![ev];
        while let Some(ev) = pending.pop() {
            for a in self.agent.step(ev).expect("agent step") {
                match a {
                    UpdateAction::WriteBcr { write_copy, record } => {
                        self.copies[write_copy as usize] = f6::bcr_encode(&record);
                        pending.push(UpdateEvent::StorageDone { ok: true });
                    }
                    UpdateAction::EraseSlot { slot } => {
                        self.slots[slot as usize].clear();
                        pending.push(UpdateEvent::StorageDone { ok: true });
                    }
                    UpdateAction::WriteSlot { slot, offset, data } => {
                        let s = &mut self.slots[slot as usize];
                        s.truncate(offset as usize);
                        s.extend(data);
                        pending.push(UpdateEvent::StorageDone { ok: true });
                    }
                    UpdateAction::Readback { slot, length } => {
                        // D-F5-3: judge what was stored, not what arrived.
                        let rec = self.agent.record().unwrap();
                        let dev = DeviceState {
                            device_class: f5::device_class(CLASS),
                            active_version: rec.slot_version[rec.active_slot as usize],
                            rollback_floor: rec.rollback_floor,
                            image_max: 1 << 20,
                        };
                        let img = &self.slots[slot as usize][..length as usize];
                        let r = f5::judge(self.ops.clone(), &self.anchors, &dev, &[img], true).unwrap();
                        pending.push(UpdateEvent::Verdict(r));
                    }
                    UpdateAction::Report { status, .. } => self.reports.push(status),
                    UpdateAction::Reboot => self.rebooted = true,
                }
            }
        }
    }

    /// Perform the device transfer's actions that concern F6.
    fn on_action(&mut self, a: &Action, done: &mut Option<(Outcome, u16)>) {
        match a {
            Action::Negotiated { agreed } => {
                self.agent_step(UpdateEvent::InstallBegin { image_len: agreed.tsize });
                self.offset = 0;
            }
            Action::Deliver { data, .. } => {
                self.agent_step(UpdateEvent::Chunk { offset: self.offset, data: data.clone() });
                self.offset += data.len() as u32;
            }
            Action::Done { outcome, error_code } => {
                *done = Some((*outcome, *error_code));
                self.agent_step(UpdateEvent::InstallEnd { outcome: *outcome });
            }
            _ => {}
        }
    }
}

/// One whole update: the device and the transfer's DONE.
fn run_update(image: Vec<u8>, session_ok: bool) -> (Device, Option<(Outcome, u16)>) {
    let mut dev = Device::new();
    let srv_ops: Rc<dyn CryptoOps> = Rc::new(RefCrypto::with_kem_sk(&SK_S));
    let mut resp = HsResponder::new(
        &HsRespConfig { table_max: 4, refuse_when_full: false, session_lifetime_ms: 600_000 },
        srv_ops.clone(),
        &RefCrypto::kem_public_key(&SK_S),
        &PROFILE_PQ_SERVER,
    )
    .unwrap();
    let mut now = 0u32;

    // F3: the handshake, device port to port 69.
    let (mut hs, acts) =
        HsInitiator::start(&HsConfig::default(), dev.ops.clone(), &dev.anchors, &server_ep(), &[b'E'; 32], &[b'N'; 32], now)
            .unwrap();
    let HsAction::Send { packet: keminit, .. } = &acts[0] else { panic!("KEMINIT") };
    let HsAction::Send { packet: reply, .. } = resp.handle(now, &device_ep(), &wire(keminit)).unwrap() else {
        panic!("KEMREPLY")
    };
    let acts = hs
        .step(&Event::new(5, EventKind::Packet { source: server_ep(), packet: wire(&reply) }))
        .unwrap();
    let Some(HsAction::Established { session_id: sid }) = acts.last().cloned() else { panic!("not established") };

    // F1 with F4: the device's read.
    let sid_hex = String::from_utf8(f1::hex(&sid)).unwrap();
    let nonce_hex = String::from_utf8(f1::hex(&[0x42; 16])).unwrap();
    let request = Packet::request(
        f2::RRQ,
        "fw.bin",
        "octet",
        &[("blksize", "1428"), ("tsize", "0"), ("pqsid", &sid_hex), ("pqnonce", &nonce_hex)],
    );
    let mut cfg = XferConfig::new(Role::Initiator, Direction::Read);
    cfg.pq_required = true;
    cfg.tsize_max = 1 << 20;
    let mut device = {
        let (hs, request) = (&hs, request.clone());
        PqEndpoint::new(
            cfg,
            PROFILE_PQ_DEVICE,
            Some(dev.ops.clone()),
            KeySource::Derive(Box::new(move |a| hs.transfer_keys(&request, a))),
            8,
        )
    };
    let mut server: Option<PqEndpoint> = None;
    let mut done = None;
    // (to the server?, source, packet)
    let mut inbox: VecDeque<(bool, Endpoint, Packet)> = VecDeque::new();
    for a in device.start_initiator(&server_ep(), &request, now).unwrap() {
        if let Action::Send { packet, .. } = a {
            inbox.push_back((true, device_ep(), packet));
        }
    }
    while let Some((to_server, src, pkt)) = inbox.pop_front() {
        now += 10;
        let pkt = wire(&pkt);
        if to_server {
            let mut outs: VecDeque<Action> = match server.as_mut() {
                None => {
                    // A request at port 69: F3's table, then the decision.
                    let sid_rx = f1::hexval::<8>(f2::option_value(&pkt, b"pqsid"));
                    let live = session_ok && sid_rx.is_some_and(|s| resp.lookup(now, &s).unwrap());
                    let facts = RequestFacts {
                        file_exists: true,
                        file_permitted: true,
                        resource_protected: true,
                        session_valid: live,
                        file_size: image.len() as u32,
                        space_available: 0,
                    };
                    let (resp, req) = (&resp, pkt.clone());
                    let mut ep = PqEndpoint::new(
                        XferConfig::new(Role::Responder, Direction::Read),
                        PROFILE_PQ_SERVER,
                        Some(srv_ops.clone()),
                        KeySource::Derive(Box::new(move |a| resp.transfer_keys(now, &a.session_id, &req, a))),
                        8,
                    );
                    let outs = ep.handle_request(&src, &pkt, &facts, now).unwrap();
                    if ep.machine().is_some() {
                        server = Some(ep);
                    }
                    outs.into()
                }
                Some(ep) => ep.datagram(now, &src, Ok(pkt)).unwrap().into(),
            };
            while let Some(a) = outs.pop_front() {
                match a {
                    Action::Send { packet, .. } => {
                        let from = if server.is_some() { server_tid() } else { server_ep() };
                        inbox.push_back((false, from, packet));
                    }
                    Action::RequestData { block } => {
                        let lo = ((block as usize - 1) * 1428).min(image.len());
                        let hi = (block as usize * 1428).min(image.len());
                        let ev = Event::new(now, EventKind::DataReady { block, data: image[lo..hi].to_vec() });
                        outs.extend(server.as_mut().unwrap().step(&ev).unwrap());
                    }
                    _ => {}
                }
            }
        } else {
            for a in device.datagram(now, &src, Ok(pkt)).unwrap() {
                if let Action::Send { packet, .. } = &a {
                    inbox.push_back((true, device_ep(), packet.clone()));
                }
                dev.on_action(&a, &mut done);
            }
        }
    }
    // The device's dally timer, which the simulation fires at once.
    if done.is_none() && device.machine().is_some_and(|m| m.state() == State::Dally) {
        let generation = device.machine().unwrap().generation();
        for a in device.step(&Event::new(now + 3000, EventKind::Timer { generation })).unwrap() {
            dev.on_action(&a, &mut done);
        }
    }
    drop(device);
    hs.wipe();
    (dev, done)
}

#[test]
fn update_installs_trials_and_commits() {
    let (mut dev, done) = run_update(firmware(8, 4, &VENDOR_SK), true);
    assert_eq!(done, Some((Outcome::Completed, 0)));
    assert_eq!(dev.reports, vec![Status::InstalledPending]);
    assert!(dev.rebooted);
    // Boot selection spends a trial and boots the new image in slot 1.
    dev.boot();
    assert_eq!(dev.booted, 1);
    assert_eq!(dev.agent.state(), AgentState::Trial);
    dev.agent_step(UpdateEvent::HealthOk);
    assert_eq!(dev.reports.last(), Some(&Status::Committed));
    let rec = dev.agent.record().unwrap();
    assert_eq!((rec.active_slot, rec.pending_slot, rec.rollback_floor), (1, f6::SLOT_NONE, 4));
    assert_eq!(rec.slot_valid, [0, 1]); // slot 0's epoch 3 is below the new floor 4
    dev.boot();
    assert_eq!(dev.booted, 1);
}

#[test]
fn image_signed_by_another_key_is_not_installed() {
    let (mut dev, done) = run_update(firmware(8, 4, &ROGUE_SK), true);
    assert_eq!(done, Some((Outcome::Completed, 0))); // the transfer itself was fine
    assert_eq!(dev.reports, vec![Status::Rejected]);
    dev.boot();
    assert_eq!(dev.booted, 0); // the old image still boots
}

#[test]
fn image_never_healthy_is_reverted() {
    let (mut dev, _) = run_update(firmware(8, 3, &VENDOR_SK), true);
    for _ in 0..3 {
        dev.boot(); // three trials, never healthy
        assert_eq!(dev.booted, 1);
    }
    dev.boot();
    assert_eq!(dev.booted, 0); // reverted by boot selection
}

#[test]
fn request_without_live_session_is_refused() {
    let (mut dev, done) = run_update(firmware(8, 4, &VENDOR_SK), false);
    assert_eq!(done, Some((Outcome::Aborted, 2))); // ERROR 2 from the server
    dev.boot();
    assert_eq!(dev.booted, 0);
}
