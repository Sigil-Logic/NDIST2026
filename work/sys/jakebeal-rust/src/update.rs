//! F6: the boot control record, boot selection, and the update agent
//! (`pqt_update.h`; 06-design.md D-F6-1..3).

use crate::acceptance::{AcceptResult, Verdict as AcceptVerdict};
use crate::common::{BuildParams, ComponentInfo, IMPLEMENTATION, Outcome, PqtError, Result, U32, require};

pub const BCR_LEN: usize = 36;
pub const SLOT_NONE: u8 = 0xFF;
const SEQ_MAX: u32 = u32::MAX;

pub type Copy36 = [u8; BCR_LEN];

/// `pqt_bcr`.  `Default` is the all-zero record a failed decode yields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Bcr {
    pub seq: u32,
    pub active_slot: u8,
    pub pending_slot: u8,
    pub trials_left: u8,
    pub reserved: u8,
    pub slot_version: [u32; 2],
    pub slot_epoch: [u32; 2],
    pub slot_valid: [u8; 2],
    pub reserved2: u16,
    pub rollback_floor: u32,
}

impl Bcr {
    /// Slot `s` is valid, with its epoch at or above the floor.
    pub fn slot_ok(&self, s: u8) -> bool {
        let s = s as usize;
        s < 2 && self.slot_valid[s] == 1 && self.slot_epoch[s] >= self.rollback_floor
    }

    /// D-F6-2's clearing: no pending slot, its slot marked invalid, its
    /// version and epoch left as they were.
    pub fn clear_pending(&mut self) {
        if self.pending_slot != SLOT_NONE {
            self.slot_valid[self.pending_slot as usize] = 0;
        }
        self.pending_slot = SLOT_NONE;
        self.trials_left = 0;
    }
}

/// CRC-32/ISO-HDLC: reflected polynomial 0xEDB88320, initial value and final
/// XOR 0xFFFFFFFF.
pub fn crc32(b: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &x in b {
        c ^= x as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 };
        }
    }
    !c
}

/// `pqt_bcr_encode`: serialize, computing the check field.
pub fn bcr_encode(r: &Bcr) -> Copy36 {
    let mut b = Vec::with_capacity(BCR_LEN);
    b.extend(r.seq.to_be_bytes());
    b.extend([r.active_slot, r.pending_slot, r.trials_left, r.reserved]);
    r.slot_version.iter().for_each(|v| b.extend(v.to_be_bytes()));
    r.slot_epoch.iter().for_each(|e| b.extend(e.to_be_bytes()));
    b.extend(r.slot_valid);
    b.extend(r.reserved2.to_be_bytes());
    b.extend(r.rollback_floor.to_be_bytes());
    let check = crc32(&b);
    b.extend(check.to_be_bytes());
    b.try_into().unwrap()
}

/// `pqt_bcr_decode`: the record and whether it is valid (D-F6-1); an
/// invalid copy yields the zeroed record.
pub fn bcr_decode(b: &Copy36) -> (Bcr, bool) {
    let be = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().unwrap());
    let r = Bcr {
        seq: be(0),
        active_slot: b[4],
        pending_slot: b[5],
        trials_left: b[6],
        reserved: b[7],
        slot_version: [be(8), be(12)],
        slot_epoch: [be(16), be(20)],
        slot_valid: [b[24], b[25]],
        reserved2: u16::from_be_bytes([b[26], b[27]]),
        rollback_floor: be(28),
    };
    let valid = crc32(&b[..32]) == be(32)
        && r.active_slot <= 1
        && (r.pending_slot <= 1 || r.pending_slot == SLOT_NONE)
        && r.pending_slot != r.active_slot
        && (r.pending_slot != SLOT_NONE || r.trials_left == 0)
        && r.slot_valid.iter().all(|&v| v <= 1)
        && r.reserved == 0
        && r.reserved2 == 0;
    if valid { (r, true) } else { (Bcr::default(), false) }
}

/// The current record and the copy holding it: the valid copy with the
/// greater seq, copy 0 on a tie.
pub fn current(copy0: &Copy36, copy1: &Copy36) -> Option<(Bcr, u8)> {
    let (r0, v0) = bcr_decode(copy0);
    let (r1, v1) = bcr_decode(copy1);
    match (v0, v1) {
        (true, true) if r0.seq >= r1.seq => Some((r0, 0)),
        (true, false) => Some((r0, 0)),
        (_, true) => Some((r1, 1)),
        _ => None,
    }
}

// --- Boot selection (D-F6-2) ---------------------------------------------------

/// `pqt_boot_decision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootDecision {
    pub boot_slot: u8,
    pub write_first: bool,
    pub write_copy: u8,
    pub record: Copy36,
}

/// `pqt_boot_select`: a pure function of the two stored copies.
pub fn boot_select(copy0: &Copy36, copy1: &Copy36) -> BootDecision {
    let mut d = BootDecision { boot_slot: SLOT_NONE, write_first: false, write_copy: 0, record: [0; BCR_LEN] };
    let Some((mut rec, which)) = current(copy0, copy1) else {
        return d; // 1: recovery
    };
    let other = 1 - which;
    let p = rec.pending_slot;
    if p != SLOT_NONE {
        if rec.slot_ok(p) && rec.trials_left > 0 && (rec.seq as u64) < U32 - 2 {
            // 2: spend a trial, then boot it.
            let mut w = rec;
            w.seq += 1;
            w.trials_left -= 1;
            return BootDecision { boot_slot: p, write_first: true, write_copy: other, record: bcr_encode(&w) };
        }
        if rec.seq < SEQ_MAX {
            // 3: clear the pending slot, and go on with that record.
            rec.seq += 1;
            rec.clear_pending();
            d = BootDecision { boot_slot: SLOT_NONE, write_first: true, write_copy: other, record: bcr_encode(&rec) };
        }
    }
    if rec.slot_ok(rec.active_slot) {
        d.boot_slot = rec.active_slot; // 4
    }
    d // 5: otherwise recovery
}

/// The slot boot selection chose, read back from the record it left (D-F6-3).
pub fn chosen_slot(rec: &Bcr) -> u8 {
    let p = rec.pending_slot;
    if p != SLOT_NONE && rec.slot_ok(p) && rec.seq < SEQ_MAX {
        p
    } else if rec.slot_ok(rec.active_slot) {
        rec.active_slot
    } else {
        SLOT_NONE
    }
}

// --- The update agent (D-F6-3) ---------------------------------------------------

/// Octets the agent passes through without reading them: a `pqt_bytes`
/// view.  The agent needs only their length.
pub trait Span: Clone {
    fn span_len(&self) -> u64;
}

impl Span for Vec<u8> {
    fn span_len(&self) -> u64 {
        self.len() as u64
    }
}

impl Span for &[u8] {
    fn span_len(&self) -> u64 {
        self.len() as u64
    }
}

/// `pqt_update_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    InstalledPending = 1,
    Committed = 2,
    Rejected = 3,
    TransferFailed = 4,
    StorageFailed = 5,
    TooLarge = 6,
    BusyInTrial = 7,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Status::InstalledPending => "INSTALLED_PENDING",
            Status::Committed => "COMMITTED",
            Status::Rejected => "REJECTED",
            Status::TransferFailed => "TRANSFER_FAILED",
            Status::StorageFailed => "STORAGE_FAILED",
            Status::TooLarge => "TOO_LARGE",
            Status::BusyInTrial => "BUSY_IN_TRIAL",
        }
    }
}

/// `pqt_update_config`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateConfig {
    pub slot_capacity: u32,
    pub trial_boots: u8,
}

/// `pqt_update_event`.
#[derive(Debug, Clone)]
pub enum UpdateEvent<D: Span> {
    Start { copy0: Copy36, copy1: Copy36, booted_slot: u8 },
    HealthOk,
    InstallBegin { image_len: u32 },
    Chunk { offset: u32, data: D },
    InstallEnd { outcome: Outcome },
    Verdict(AcceptResult),
    StorageDone { ok: bool },
    Cancel,
}

/// `pqt_update_action`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateAction<D: Span> {
    WriteBcr { write_copy: u8, record: Bcr },
    EraseSlot { slot: u8 },
    WriteSlot { slot: u8, offset: u32, data: D },
    Readback { slot: u8, length: u32 },
    Reboot,
    /// `reason` accompanies REJECTED only.
    Report { status: Status, reason: Option<AcceptVerdict> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentState {
    New,
    Idle,
    Trial,
    Invalidating,
    Erasing,
    Receiving,
    Writing,
    Verifying,
    Marking,
    Rebooting,
    Committing,
}

pub struct UpdateAgent {
    cfg: UpdateConfig,
    state: AgentState,
    /// The current record and the copy holding it.
    rec: Bcr,
    copy: u8,
    /// A WRITE_BCR awaiting its STORAGE_DONE.
    pending_write: Option<(Bcr, u8)>,
    target: u8,
    written: u64,
}

fn report<D: Span>(status: Status) -> UpdateAction<D> {
    UpdateAction::Report { status, reason: None }
}

impl UpdateAgent {
    /// `pqt_update_init`.
    pub fn new(cfg: &UpdateConfig) -> UpdateAgent {
        UpdateAgent {
            cfg: *cfg,
            state: AgentState::New,
            rec: Bcr::default(),
            copy: 0,
            pending_write: None,
            target: 0,
            written: 0,
        }
    }

    pub fn state(&self) -> AgentState {
        self.state
    }

    /// `pqt_update_record`: the current record as the agent believes it is
    /// persisted.
    pub fn record(&self) -> Result<Bcr> {
        require(self.state != AgentState::New, PqtError::State)?;
        Ok(self.rec)
    }

    fn write_bcr<D: Span>(&mut self, mut new: Bcr) -> Result<UpdateAction<D>> {
        require(self.rec.seq < SEQ_MAX, PqtError::State)?; // seq does not wrap
        new.seq = self.rec.seq + 1;
        let write_copy = 1 - self.copy;
        self.pending_write = Some((new, write_copy));
        Ok(UpdateAction::WriteBcr { write_copy, record: new })
    }

    /// `pqt_update_step`.
    pub fn step<D: Span>(&mut self, ev: UpdateEvent<D>) -> Result<Vec<UpdateAction<D>>> {
        use AgentState::*;
        let s = self.state;
        if let UpdateEvent::Start { copy0, copy1, booted_slot } = &ev {
            require(s == New, PqtError::State)?;
            let (rec, which) = current(copy0, copy1).ok_or(PqtError::InvalidArgument)?;
            let chosen = chosen_slot(&rec);
            require(chosen != SLOT_NONE && *booted_slot == chosen, PqtError::InvalidArgument)?;
            self.rec = rec;
            self.copy = which;
            self.state = if *booted_slot == rec.pending_slot { Trial } else { Idle };
            return Ok(vec![]);
        }
        require(s != New, PqtError::State)?;
        match ev {
            UpdateEvent::Start { .. } => unreachable!(),
            UpdateEvent::StorageDone { ok } => {
                require(
                    matches!(s, Invalidating | Erasing | Writing | Verifying | Marking | Committing),
                    PqtError::State,
                )?;
                if !ok {
                    self.pending_write = None;
                    self.state = if s == Committing { Trial } else { Idle };
                    return Ok(vec![report(Status::StorageFailed)]);
                }
                require(s != Verifying, PqtError::State)?; // READBACK completes with VERDICT
                if let Some((rec, copy)) = self.pending_write.take() {
                    self.rec = rec;
                    self.copy = copy;
                }
                Ok(match s {
                    Invalidating => {
                        self.state = Erasing;
                        vec![UpdateAction::EraseSlot { slot: self.target }]
                    }
                    Erasing | Writing => {
                        self.state = Receiving;
                        vec![]
                    }
                    Marking => {
                        self.state = Rebooting;
                        vec![report(Status::InstalledPending), UpdateAction::Reboot]
                    }
                    _ => {
                        self.state = Idle; // Committing
                        vec![report(Status::Committed)]
                    }
                })
            }
            UpdateEvent::InstallBegin { image_len } => {
                if s == Trial {
                    return Ok(vec![report(Status::BusyInTrial)]);
                }
                require(s == Idle, PqtError::State)?;
                if image_len > self.cfg.slot_capacity {
                    return Ok(vec![report(Status::TooLarge)]);
                }
                let target = 1 - self.rec.active_slot;
                let mut new = self.rec;
                let t = target as usize;
                new.slot_valid[t] = 0;
                new.slot_version[t] = 0;
                new.slot_epoch[t] = 0;
                new.pending_slot = SLOT_NONE;
                new.trials_left = 0;
                let act = self.write_bcr(new)?;
                (self.target, self.written, self.state) = (target, 0, Invalidating);
                Ok(vec![act])
            }
            UpdateEvent::Chunk { offset, data } => {
                if matches!(s, Idle | Trial) {
                    return Ok(vec![]);
                }
                require(s == Receiving, PqtError::State)?;
                require(offset as u64 == self.written, PqtError::InvalidArgument)?;
                let len = data.span_len();
                if len == 0 {
                    return Ok(vec![]);
                }
                // offset never exceeds the capacity, so this cannot wrap.
                if len > self.cfg.slot_capacity as u64 - offset as u64 {
                    self.state = Idle;
                    return Ok(vec![report(Status::TooLarge)]);
                }
                self.written += len;
                self.state = Writing;
                Ok(vec![UpdateAction::WriteSlot { slot: self.target, offset, data }])
            }
            UpdateEvent::InstallEnd { outcome } => {
                if matches!(s, Idle | Trial) {
                    return Ok(vec![]);
                }
                require(s == Receiving, PqtError::State)?;
                if outcome != Outcome::Completed {
                    self.state = Idle;
                    return Ok(vec![report(Status::TransferFailed)]);
                }
                self.state = Verifying;
                Ok(vec![UpdateAction::Readback { slot: self.target, length: self.written as u32 }])
            }
            UpdateEvent::Cancel => {
                if matches!(s, Idle | Trial) {
                    return Ok(vec![]);
                }
                require(s == Receiving, PqtError::State)?;
                self.state = Idle;
                Ok(vec![report(Status::TransferFailed)])
            }
            UpdateEvent::Verdict(v) => {
                require(s == Verifying, PqtError::State)?;
                if v.verdict != AcceptVerdict::Accept {
                    self.state = Idle;
                    return Ok(vec![UpdateAction::Report { status: Status::Rejected, reason: Some(v.verdict) }]);
                }
                let mut new = self.rec;
                let t = self.target as usize;
                new.slot_valid[t] = 1;
                new.slot_version[t] = v.header.version;
                new.slot_epoch[t] = v.header.security_epoch;
                new.pending_slot = self.target;
                new.trials_left = self.cfg.trial_boots;
                let act = self.write_bcr(new)?;
                self.state = Marking;
                Ok(vec![act])
            }
            UpdateEvent::HealthOk => {
                if s == Idle {
                    return Ok(vec![]);
                }
                require(s == Trial, PqtError::State)?;
                let mut new = self.rec;
                let a = new.pending_slot;
                new.active_slot = a;
                new.pending_slot = SLOT_NONE;
                new.trials_left = 0;
                new.rollback_floor = new.rollback_floor.max(new.slot_epoch[a as usize]);
                let o = 1 - a as usize;
                if new.slot_epoch[o] < new.rollback_floor {
                    new.slot_valid[o] = 0;
                }
                let act = self.write_bcr(new)?;
                self.state = Committing;
                Ok(vec![act])
            }
        }
    }
}

pub fn info() -> ComponentInfo {
    ComponentInfo { part: "F6", name: "pqt-update", implementation: IMPLEMENTATION, params: BuildParams::reference(0) }
}
