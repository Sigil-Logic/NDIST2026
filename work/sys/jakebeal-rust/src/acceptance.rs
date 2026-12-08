//! F5: the firmware acceptance policy (`pqt_acceptance.h`; 06-design.md
//! D-F5-1..3).
//!
//! The judgment streams.  It keeps the 68-octet header, a running hash of the
//! payload, and the octets after the payload that may turn out to be the
//! signature, and it stops absorbing, keeping only a count, once `image_max`
//! is passed (PQT-REQ-506).  So the verdict is the same however the image is
//! split.

use std::rc::Rc;

use crate::common::{BuildParams, ComponentInfo, IMPLEMENTATION, PqtError, Result, require};
use crate::crypto::{CryptoOps, Digest32, HASH_LEN, IncHash, SIG_LEN};
use crate::handshake::TrustAnchors;

pub const MAGIC: &[u8; 4] = b"PQFW";
pub const FORMAT_V1: u8 = 1;
pub const SUITE_V1: u8 = 1;
pub const HEADER_LEN: usize = 68;
pub const CLASS_LEN: usize = 16;
pub const SIG_LABEL: &[u8] = b"PQT-v1 firmware";

/// `pqt_accept_verdict`, in D-F5-2's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Verdict {
    Accept = 0,
    Incomplete = 1,
    TooLarge = 2,
    Malformed = 3,
    BadSignature = 4,
    DigestMismatch = 5,
    WrongDevice = 6,
    Rollback = 7,
    NotNewer = 8,
}

const VERDICTS: [(Verdict, &str); 9] = [
    (Verdict::Accept, "ACCEPT"),
    (Verdict::Incomplete, "INCOMPLETE"),
    (Verdict::TooLarge, "TOO_LARGE"),
    (Verdict::Malformed, "MALFORMED"),
    (Verdict::BadSignature, "BAD_SIGNATURE"),
    (Verdict::DigestMismatch, "DIGEST_MISMATCH"),
    (Verdict::WrongDevice, "WRONG_DEVICE"),
    (Verdict::Rollback, "ROLLBACK"),
    (Verdict::NotNewer, "NOT_NEWER"),
];

impl Verdict {
    pub fn name(self) -> &'static str {
        VERDICTS[self as usize].1
    }

    pub fn from_name(s: &str) -> Option<Verdict> {
        VERDICTS.iter().find(|(_, n)| *n == s).map(|(v, _)| *v)
    }
}

/// `pqt_fw_header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FwHeader {
    pub format: u8,
    pub sig_suite: u8,
    pub device_class: [u8; CLASS_LEN],
    pub version: u32,
    pub security_epoch: u32,
    pub payload_len: u32,
    pub payload_digest: Digest32,
}

/// `pqt_device_state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceState {
    pub device_class: [u8; CLASS_LEN],
    pub active_version: u32,
    pub rollback_floor: u32,
    pub image_max: u32,
}

/// `pqt_accept_result`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptResult {
    pub verdict: Verdict,
    /// The verdict is DIGEST_MISMATCH or later: checks 1 to 4 passed.
    pub header_valid: bool,
    pub header: FwHeader,
}

/// A device class, zero-padded (or cut) to 16 octets.
pub fn device_class(s: &[u8]) -> [u8; CLASS_LEN] {
    let mut c = [0u8; CLASS_LEN];
    let n = s.len().min(CLASS_LEN);
    c[..n].copy_from_slice(&s[..n]);
    c
}

/// The 68 header octets of D-F5-1.
pub fn make_header(class: &[u8], version: u32, epoch: u32, payload_len: u32, digest: &[u8]) -> Vec<u8> {
    let mut h = MAGIC.to_vec();
    h.extend([FORMAT_V1, SUITE_V1, 0, 0]);
    h.extend(device_class(class));
    h.extend(version.to_be_bytes());
    h.extend(epoch.to_be_bytes());
    h.extend(payload_len.to_be_bytes());
    h.extend_from_slice(digest);
    h
}

fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
}

pub fn parse_header(h: &[u8]) -> FwHeader {
    FwHeader {
        format: h[4],
        sig_suite: h[5],
        device_class: h[8..24].try_into().unwrap(),
        version: be32(h, 24),
        security_epoch: be32(h, 28),
        payload_len: be32(h, 32),
        payload_digest: h[36..68].try_into().unwrap(),
    }
}

/// One judgment in progress: `pqt_accept_begin`, `_absorb`, `_finish`.
pub struct Accept {
    ops: Rc<dyn CryptoOps>,
    vendor_vk: Vec<u8>,
    device: DeviceState,
    /// Octets offered, all of them.
    total: u64,
    header: Vec<u8>,
    payload_len: Option<u64>,
    hash: Option<Box<dyn IncHash>>,
    /// Octets after the payload, at most SIG_LEN.
    trailer: Vec<u8>,
    finished: bool,
}

impl Accept {
    pub fn begin(ops: Rc<dyn CryptoOps>, anchors: &TrustAnchors, device: &DeviceState) -> Accept {
        let hash = Some(ops.hash_init());
        Accept {
            ops,
            vendor_vk: anchors.vendor_sig_vk.clone(),
            device: *device,
            total: 0,
            header: Vec::with_capacity(HEADER_LEN),
            payload_len: None,
            hash,
            trailer: Vec::new(),
            finished: false,
        }
    }

    /// `pqt_accept_absorb`: chunks may be any length, empty included.
    pub fn absorb(&mut self, chunk: &[u8]) -> Result<()> {
        require(!self.finished, PqtError::State)?;
        let start = self.total;
        self.total += chunk.len() as u64;
        let image_max = self.device.image_max as u64;
        if start >= image_max {
            return Ok(()); // past image_max: count only
        }
        let mut chunk = &chunk[..chunk.len().min((image_max - start) as usize)];
        let mut pos = start;
        if pos < HEADER_LEN as u64 {
            let take = chunk.len().min(HEADER_LEN - pos as usize);
            self.header.extend_from_slice(&chunk[..take]);
            chunk = &chunk[take..];
            pos += take as u64;
            if self.header.len() == HEADER_LEN {
                self.payload_len = Some(be32(&self.header, 32) as u64);
            }
        }
        if chunk.is_empty() {
            return Ok(());
        }
        let end_payload = HEADER_LEN as u64 + self.payload_len.expect("the header is complete");
        if pos < end_payload {
            let take = chunk.len().min((end_payload - pos).min(usize::MAX as u64) as usize);
            self.hash.as_mut().unwrap().update(&chunk[..take]);
            chunk = &chunk[take..];
        }
        let room = SIG_LEN.saturating_sub(self.trailer.len());
        self.trailer.extend_from_slice(&chunk[..chunk.len().min(room)]);
        Ok(())
    }

    /// `pqt_accept_finish`: the first verdict of D-F5-2 whose condition holds.
    pub fn finish(&mut self, transfer_completed: bool) -> Result<AcceptResult> {
        require(!self.finished, PqtError::State)?;
        self.finished = true;
        let digest = self.hash.take().unwrap().finish();
        let no = |verdict| Ok(AcceptResult { verdict, header_valid: false, header: FwHeader::default() });
        if !transfer_completed {
            return no(Verdict::Incomplete);
        }
        if self.total > self.device.image_max as u64 {
            return no(Verdict::TooLarge);
        }
        let h = &self.header;
        // In 64 bits, 68 + payload_len + 7856 cannot wrap (PQT-SC-501.2).
        if h.len() < HEADER_LEN
            || &h[0..4] != MAGIC
            || h[4] != FORMAT_V1
            || h[5] != SUITE_V1
            || h[6..8] != [0, 0]
            || self.total != HEADER_LEN as u64 + self.payload_len.unwrap() + SIG_LEN as u64
        {
            return no(Verdict::Malformed);
        }
        let mut msg = SIG_LABEL.to_vec();
        msg.extend_from_slice(h);
        if !self.ops.sig_verify(&self.vendor_vk, &msg, &self.trailer) {
            return no(Verdict::BadSignature);
        }
        let header = parse_header(h);
        let ok = |verdict| Ok(AcceptResult { verdict, header_valid: true, header });
        if digest != header.payload_digest {
            return ok(Verdict::DigestMismatch);
        }
        if header.device_class != self.device.device_class {
            return ok(Verdict::WrongDevice);
        }
        if header.security_epoch < self.device.rollback_floor {
            return ok(Verdict::Rollback);
        }
        if header.version <= self.device.active_version {
            return ok(Verdict::NotNewer);
        }
        ok(Verdict::Accept)
    }
}

const _: () = assert!(HASH_LEN == 32);

/// Begin, absorb every chunk, and finish.
pub fn judge(
    ops: Rc<dyn CryptoOps>,
    anchors: &TrustAnchors,
    device: &DeviceState,
    chunks: &[&[u8]],
    transfer_completed: bool,
) -> Result<AcceptResult> {
    let mut a = Accept::begin(ops, anchors, device);
    for c in chunks {
        a.absorb(c)?;
    }
    a.finish(transfer_completed)
}

pub fn info() -> ComponentInfo {
    ComponentInfo { part: "F5", name: "pqt-acceptance", implementation: IMPLEMENTATION, params: BuildParams::reference(0) }
}
