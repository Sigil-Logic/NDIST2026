//! F3: the PQ session handshake and its binding to each transfer
//! (`pqt_handshake.h`; 06-design.md D-F3-1..4).

use std::rc::Rc;

use crate::codec::{ERROR, HS_VERSION, KEMINIT, KEMREPLY, Packet, SUITE_V1, lower};
use crate::common::{
    BuildParams, ComponentInfo, Endpoint, FEATURE_PQ, FEATURE_REFUSE_WHEN_FULL, IMPLEMENTATION,
    Outcome, PqtError, Result, require,
};
use crate::crypto::{
    CryptoOps, HS_NONCE_LEN, KEM_ENTROPY_LEN, KEM_PK_LEN, Key, SID_LEN, SIG_VK_LEN, TAG_LEN, lp,
};
use crate::transfer::{Agreed, Event, EventKind};

pub const L_TRANSCRIPT: &[u8] = b"PQT-v1 transcript";
pub const L_SESSION: &[u8] = b"PQT-v1 session";
pub const L_CONFIRM: &[u8] = b"PQT-v1 confirm";
pub const L_TRANSFER: &[u8] = b"PQT-v1 transfer";
pub const L_DATA: &[u8] = b"PQT-v1 data";
pub const L_ACK: &[u8] = b"PQT-v1 ack";

/// `pqt_trust_anchors`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchors {
    pub server_kem_pk: Vec<u8>,
    pub vendor_sig_vk: Vec<u8>,
}

impl Default for TrustAnchors {
    fn default() -> Self {
        TrustAnchors { server_kem_pk: vec![0; KEM_PK_LEN], vendor_sig_vk: vec![0; SIG_VK_LEN] }
    }
}

/// `pqt_xfer_keys`.  Secret: wipe after use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XferKeys {
    pub data_key: Key,
    pub ack_key: Key,
}

/// `pqt_hs_config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsConfig {
    pub retransmit_max: u8,
    pub auth_failure_max: u8,
    pub rto_initial_ms: u32,
    pub rto_max_ms: u32,
}

impl Default for HsConfig {
    fn default() -> Self {
        HsConfig { retransmit_max: 5, auth_failure_max: 8, rto_initial_ms: 1000, rto_max_ms: 8000 }
    }
}

/// `pqt_hs_action`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HsAction {
    /// Nothing to send: a refused KEMINIT.
    None,
    Send { dest: Endpoint, packet: Packet },
    SetTimer { ms: u32, generation: u32 },
    CancelTimer,
    Established { session_id: [u8; SID_LEN] },
    Failed { outcome: Outcome, error_code: u16 },
}

// --- The key schedule (D-F3-2, D-F3-3) ------------------------------------------

/// `(sid, Ks, confirm)` for one KEM exchange.
pub fn session_keys(
    ops: &dyn CryptoOps,
    pk: &[u8],
    nonce: &[u8],
    ct: &[u8],
    ss: &[u8],
) -> ([u8; SID_LEN], Key, [u8; TAG_LEN]) {
    let mut t = L_TRANSCRIPT.to_vec();
    t.extend_from_slice(&ops.hash(pk));
    t.extend_from_slice(nonce);
    t.extend_from_slice(ct);
    let th = ops.hash(&t);
    let sid: [u8; SID_LEN] = th[..SID_LEN].try_into().unwrap();
    let ks = ops.kdf(ss, L_SESSION, &th);
    let kc = ops.kdf(&ks, L_CONFIRM, b"");
    (sid, ks, ops.mac(&kc, &sid))
}

/// `B`: the request's meaning and the agreed values (D-F3-3).
pub fn binding(request: &Packet, a: &Agreed) -> Vec<u8> {
    let mut b = request.opcode.to_be_bytes().to_vec();
    b.extend(lp(&request.filename));
    b.extend(lp(&lower(&request.mode)));
    b.extend((request.options.len() as u16).to_be_bytes());
    let mut opts: Vec<_> = request.options.iter().collect();
    opts.sort_by_key(|(k, _)| lower(k));
    for (k, v) in opts {
        b.extend(lp(&lower(k)));
        b.extend(lp(v));
    }
    let start = b.len();
    b.extend(a.blksize.to_be_bytes());
    b.extend([a.timeout_s, a.tsize_known]);
    b.extend(a.tsize.to_be_bytes());
    b.extend([a.pq, a.accepted]);
    b.extend(a.session_id);
    b.extend(a.xfer_nonce);
    debug_assert_eq!(b.len() - start, 34);
    b
}

pub fn transfer_keys(ops: &dyn CryptoOps, ks: &[u8], request: &Packet, agreed: &Agreed) -> XferKeys {
    let kx = ops.kdf(ks, L_TRANSFER, &ops.hash(&binding(request, agreed)));
    XferKeys { data_key: ops.kdf(&kx, L_DATA, b""), ack_key: ops.kdf(&kx, L_ACK, b"") }
}

// --- The initiator (PQT-AC-05) --------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HsState {
    Wait,
    Up,
    Down,
    Wiped,
}

pub struct HsInitiator {
    cfg: HsConfig,
    ops: Rc<dyn CryptoOps>,
    server: Endpoint,
    sid: [u8; SID_LEN],
    ks: Key,
    keminit: Packet,
    state: HsState,
    rto: u64,
    generation: u32,
    retries: u8,
    failures: u32,
}

impl HsInitiator {
    /// `pqt_hs_start`: emits SEND(KEMINIT to server) and SET_TIMER.
    pub fn start(
        cfg: &HsConfig,
        ops: Rc<dyn CryptoOps>,
        anchors: &TrustAnchors,
        server: &Endpoint,
        kem_entropy: &[u8],
        nonce: &[u8],
        _now_ms: u32,
    ) -> Result<(HsInitiator, Vec<HsAction>)> {
        require(1 <= cfg.rto_initial_ms && cfg.rto_initial_ms <= cfg.rto_max_ms, PqtError::InvalidArgument)?;
        require(
            kem_entropy.len() == KEM_ENTROPY_LEN && nonce.len() == HS_NONCE_LEN,
            PqtError::InvalidArgument,
        )?;
        let (ct, mut ss) = ops.kem_encaps(&anchors.server_kem_pk, kem_entropy)?;
        let (sid, ks, _confirm) = session_keys(&*ops, &anchors.server_kem_pk, nonce, &ct, &ss);
        ss.fill(0); // PQT-REQ-311
        let keminit = Packet {
            opcode: KEMINIT,
            hs_version: HS_VERSION,
            hs_suite: SUITE_V1,
            hs_nonce: nonce.to_vec(),
            kem_ciphertext: ct,
            ..Default::default()
        };
        let h = HsInitiator {
            cfg: *cfg,
            ops,
            server: server.clone(),
            sid,
            ks,
            keminit: keminit.clone(),
            state: HsState::Wait,
            rto: cfg.rto_initial_ms as u64,
            generation: 1,
            retries: 0,
            failures: 0,
        };
        let acts = vec![
            HsAction::Send { dest: server.clone(), packet: keminit },
            HsAction::SetTimer { ms: cfg.rto_initial_ms, generation: 1 },
        ];
        Ok((h, acts))
    }

    pub fn state(&self) -> HsState {
        self.state
    }

    /// `pqt_hs_step`.
    pub fn step(&mut self, ev: &Event) -> Result<Vec<HsAction>> {
        require(self.state == HsState::Wait, PqtError::State)?;
        match &ev.kind {
            EventKind::Packet { source, packet: p } => {
                if *source != self.server {
                    return Ok(vec![]); // only the server's endpoint, port 69
                }
                if p.opcode == KEMREPLY {
                    let kc = self.ops.kdf(&self.ks, L_CONFIRM, b"");
                    if p.session_id == self.sid && self.ops.mac_verify(&kc, &p.session_id, &p.tag) {
                        self.state = HsState::Up;
                        return Ok(vec![
                            HsAction::CancelTimer,
                            HsAction::Established { session_id: self.sid },
                        ]);
                    }
                    self.failures += 1;
                    if self.failures >= self.cfg.auth_failure_max as u32 {
                        return Ok(self.fail(Outcome::Aborted, 0));
                    }
                    return Ok(vec![]);
                }
                if p.opcode == ERROR {
                    return Ok(self.fail(Outcome::Aborted, p.error_code));
                }
                Ok(vec![])
            }
            EventKind::Timer { generation } => {
                if *generation != self.generation {
                    return Ok(vec![]);
                }
                if self.retries >= self.cfg.retransmit_max {
                    return Ok(self.fail(Outcome::Abandoned, 0));
                }
                self.retries += 1;
                self.rto = (2 * self.rto).min(self.cfg.rto_max_ms as u64);
                self.generation += 1;
                Ok(vec![
                    HsAction::Send { dest: self.server.clone(), packet: self.keminit.clone() },
                    HsAction::SetTimer { ms: self.rto as u32, generation: self.generation },
                ])
            }
            EventKind::Cancel { .. } => Ok(self.fail(Outcome::Aborted, 0)),
            _ => Ok(vec![]), // MALFORMED and the rest
        }
    }

    fn fail(&mut self, outcome: Outcome, error_code: u16) -> Vec<HsAction> {
        self.state = HsState::Down;
        self.ks.fill(0);
        vec![HsAction::CancelTimer, HsAction::Failed { outcome, error_code }]
    }

    /// `pqt_hs_transfer_keys`: `request` exactly as sent.
    pub fn transfer_keys(&self, request: &Packet, agreed: &Agreed) -> Result<XferKeys> {
        require(self.state == HsState::Up, PqtError::State)?;
        Ok(transfer_keys(&*self.ops, &self.ks, request, agreed))
    }

    /// `pqt_hs_wipe` (PQT-REQ-311).
    pub fn wipe(&mut self) {
        self.ks.fill(0);
        self.state = HsState::Wiped;
    }
}

// --- The responder (PQT-AC-06) --------------------------------------------------

/// `pqt_hs_resp_config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsRespConfig {
    pub table_max: u16,
    pub refuse_when_full: bool,
    pub session_lifetime_ms: u32,
}

#[derive(Debug, Clone)]
struct Entry {
    sid: [u8; SID_LEN],
    ks: Key,
    created_ms: u32,
}

pub struct HsResponder {
    cfg: HsRespConfig,
    ops: Rc<dyn CryptoOps>,
    server_pk: Vec<u8>,
    slots: Vec<Option<Entry>>,
    wiped: bool,
}

impl HsResponder {
    /// `pqt_hs_resp_init`.  `ops` must be configured with the server's KEM
    /// secret key; `build` is the build this F3 reports.
    pub fn new(
        cfg: &HsRespConfig,
        ops: Rc<dyn CryptoOps>,
        server_pk: &[u8],
        build: &BuildParams,
    ) -> Result<HsResponder> {
        let bad = PqtError::InvalidArgument;
        require(cfg.table_max >= 1, bad)?;
        require(1 <= cfg.session_lifetime_ms && cfg.session_lifetime_ms < 1 << 31, bad)?;
        // PQT-REQ-235: refuse_when_full equals the build's own bit.
        require(cfg.refuse_when_full == build.has(FEATURE_REFUSE_WHEN_FULL), bad)?;
        require(build.has(FEATURE_PQ), bad)?;
        require(server_pk.len() == KEM_PK_LEN, bad)?;
        Ok(HsResponder {
            cfg: *cfg,
            ops,
            server_pk: server_pk.to_vec(),
            slots: vec![None; cfg.table_max as usize],
            wiped: false,
        })
    }

    fn live(&self, e: &Entry, now: u32) -> bool {
        now.wrapping_sub(e.created_ms) < self.cfg.session_lifetime_ms
    }

    fn live_with(&self, sid: &[u8], now: u32) -> Option<&Entry> {
        self.slots.iter().flatten().find(|e| self.live(e, now) && e.sid == sid)
    }

    /// `pqt_hs_resp_handle`: a KEMREPLY to `source`, or `HsAction::None` for a
    /// KEMINIT refused at a full table.
    pub fn handle(&mut self, now_ms: u32, source: &Endpoint, keminit: &Packet) -> Result<HsAction> {
        require(!self.wiped, PqtError::State)?;
        require(keminit.opcode == KEMINIT, PqtError::InvalidArgument)?;
        let mut ss = self.ops.kem_decaps(&keminit.kem_ciphertext)?;
        let (sid, mut ks, confirm) =
            session_keys(&*self.ops, &self.server_pk, &keminit.hs_nonce, &keminit.kem_ciphertext, &ss);
        ss.fill(0);
        let reply = HsAction::Send {
            dest: source.clone(),
            packet: Packet {
                opcode: KEMREPLY,
                hs_version: HS_VERSION,
                hs_suite: SUITE_V1,
                session_id: sid.to_vec(),
                tag: confirm.to_vec(),
                ..Default::default()
            },
        };
        if self.live_with(&sid, now_ms).is_some() {
            ks.fill(0);
            return Ok(reply); // a retransmission: nothing changes
        }
        for s in self.slots.iter_mut() {
            if s.as_ref().is_some_and(|e| e.sid == sid) {
                *s = None; // a dead entry with this sid
            }
        }
        let free = (0..self.slots.len())
            .find(|&i| self.slots[i].as_ref().is_none_or(|e| !self.live(e, now_ms)));
        let slot = match free {
            Some(i) => i,
            None if self.cfg.refuse_when_full => {
                ks.fill(0);
                return Ok(HsAction::None); // refused, silently (D-F3-4)
            }
            None => {
                // The oldest live entry; the lowest slot wins a tie.
                let mut best = 0;
                let age = |i: usize| now_ms.wrapping_sub(self.slots[i].as_ref().unwrap().created_ms);
                for i in 1..self.slots.len() {
                    if age(i) > age(best) {
                        best = i;
                    }
                }
                best
            }
        };
        self.slots[slot] = Some(Entry { sid, ks, created_ms: now_ms });
        Ok(reply)
    }

    /// `pqt_hs_resp_lookup`.
    pub fn lookup(&self, now_ms: u32, sid: &[u8]) -> Result<bool> {
        require(!self.wiped, PqtError::State)?;
        Ok(self.live_with(sid, now_ms).is_some())
    }

    /// `pqt_hs_resp_expire`: how many dead entries it wiped.
    pub fn expire(&mut self, now_ms: u32) -> Result<u16> {
        require(!self.wiped, PqtError::State)?;
        let mut wiped = 0;
        for i in 0..self.slots.len() {
            if self.slots[i].as_ref().is_some_and(|e| !self.live(e, now_ms)) {
                self.slots[i] = None;
                wiped += 1;
            }
        }
        Ok(wiped)
    }

    /// `pqt_hs_resp_transfer_keys`: `request` as received.
    pub fn transfer_keys(&self, now_ms: u32, sid: &[u8], request: &Packet, agreed: &Agreed) -> Result<XferKeys> {
        require(!self.wiped, PqtError::State)?;
        let e = self.live_with(sid, now_ms).ok_or(PqtError::InvalidArgument)?;
        Ok(transfer_keys(&*self.ops, &e.ks, request, agreed))
    }

    /// `pqt_hs_resp_wipe`.
    pub fn wipe(&mut self) {
        for s in self.slots.iter_mut() {
            if let Some(e) = s {
                e.ks.fill(0);
            }
            *s = None;
        }
        self.wiped = true;
    }
}

pub fn info(build: &BuildParams) -> ComponentInfo {
    ComponentInfo { part: "F3", name: "pqt-handshake", implementation: IMPLEMENTATION, params: *build }
}
