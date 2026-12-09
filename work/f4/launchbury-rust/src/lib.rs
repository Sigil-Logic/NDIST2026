//! PQ-TFTP part F4, the per-block integrity layer, in Rust behind the C ABI of
//! `pq-tftp/icd/c-api/include/pqtftp/pqt_integrity.h`.
//!
//! Two layers.  `logic.rs` is the F4 logic in safe Rust, written from the Cryptol model
//! (`work/f4/launchbury-cryptol/F4.cry`) and proved equal to it with SAW (`saw/`).  This file is
//! the C-ABI layer: it checks arguments, turns spans into slices, calls the provider through its
//! function pointers, and builds the output packets.  SAW cannot follow calls through function
//! pointers, so this layer is tested (src/properties.rs, src/traces.rs, c/smoke.c), not proved.
//! Decisions the model does not settle are marked SL-RS-Mnnn and listed in README.md.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod abi;
pub mod logic;

#[cfg(test)]
mod properties;
#[cfg(test)]
mod test_provider;
#[cfg(test)]
mod traces;

use abi::*;
use core::ffi::c_void;
use core::mem::{align_of, size_of};
use core::ptr;
use logic::{Out, Provider, State};

/// The opaque handle of pqt_integrity.h.
#[repr(C)]
pub struct PqtInteg {
    _private: [u8; 0],
}

/// One F4 instance, in the caller's memory: the model's state, the provider, and the tag the last
/// `wrap` produced, which `*wrapped` points at until the next call (pqt_integrity.h).
#[repr(C, align(16))]
pub(crate) struct Integ {
    pub(crate) ops: *const PqtCryptoOps,
    pub(crate) st: State,
    pub(crate) tag: [u8; PQT_TAG_LEN],
}

const _: () = assert!(align_of::<Integ>() == PQT_STATE_ALIGN);

/// The provider's function table as `logic::Provider`.
struct Ops<'a>(&'a PqtCryptoOps);

impl Ops<'_> {
    fn mac(&self, key: &[u8; 32], msg: &[PqtBytes], out: &mut [u8; 32]) -> bool {
        let parts = PqtParts { part: msg.as_ptr(), count: msg.len() };
        match self.0.mac {
            // SAFETY: the provider's contract (pqt_crypto.h); every pointer is valid for the call.
            Some(f) => unsafe { f(self.0.ctx, key.as_ptr(), parts, out.as_mut_ptr()) == PQT_OK },
            None => false,
        }
    }
    fn verify(&self, key: &[u8; 32], msg: &[PqtBytes], tag: &[u8]) -> u8 {
        let parts = PqtParts { part: msg.as_ptr(), count: msg.len() };
        let mut valid: PqtFlag = 0;
        let st = match self.0.mac_verify {
            // SAFETY: as above; logic.rs passes a 32-octet tag.  The provider compares in constant
            // time (PQT-REQ-406).
            Some(f) => unsafe { f(self.0.ctx, key.as_ptr(), parts, tag.as_ptr(), &mut valid) },
            None => PQT_E_CRYPTO,
        };
        if st != PQT_OK { 2 } else { (valid == 1) as u8 }
    }
}

fn bytes(s: &[u8]) -> PqtBytes {
    PqtBytes { ptr: s.as_ptr(), len: s.len() }
}

impl Provider for Ops<'_> {
    type Payload = [u8];
    fn mac_data(&self, key: &[u8; 32], block: u16, payload: &[u8], out: &mut [u8; 32]) -> bool {
        let be = block.to_be_bytes();
        self.mac(key, &[bytes(&be), bytes(payload)], out)
    }
    fn mac_ack(&self, key: &[u8; 32], block: u16, out: &mut [u8; 32]) -> bool {
        let be = block.to_be_bytes();
        self.mac(key, &[bytes(&be)], out)
    }
    fn verify_data(&self, key: &[u8; 32], block: u16, payload: &[u8], tag: &[u8]) -> u8 {
        let be = block.to_be_bytes();
        self.verify(key, &[bytes(&be), bytes(payload)], tag)
    }
    fn verify_ack(&self, key: &[u8; 32], block: u16, tag: &[u8]) -> u8 {
        let be = block.to_be_bytes();
        self.verify(key, &[bytes(&be)], tag)
    }
    fn wipe(&self, key: &mut [u8; 32]) {
        if let Some(w) = self.0.wipe {
            // SAFETY: the pointer covers exactly the array.
            unsafe { w(self.0.ctx, key.as_mut_ptr() as *mut c_void, key.len()) };
        }
    }
}

/// A span as a slice.  pqt_integrity.h requires every span of a packet passed in to be valid.
unsafe fn slice<'a>(b: PqtBytes) -> &'a [u8] {
    if b.len == 0 || b.ptr.is_null() {
        &[]
    } else {
        // SAFETY: the caller's span is valid for reads of `len` octets.
        unsafe { core::slice::from_raw_parts(b.ptr, b.len) }
    }
}

/// The instance behind a handle.  This layer never forms a reference to the whole instance, only
/// to its `st` field: `*wrapped`'s tag points into the `tag` field, and the caller may pass that
/// packet straight back in (P052), so a `&mut Integ` would invalidate the pointer it is reading
/// through (Rust's aliasing rules; Miri found this).  `tag` is only touched through raw pointers.
fn raw(g: *mut PqtInteg) -> *mut Integ {
    g as *mut Integ
}

/// The provider.  SAFETY: `i` is a live instance; init checked `ops` is non-null, and the provider
/// outlives the instance (pqt_integrity.h).
unsafe fn ops_of<'b>(i: *mut Integ) -> Ops<'b> {
    Ops(unsafe { &*(*i).ops })
}

/// The instance's cached tag.  SAFETY: `i` is a live instance.
unsafe fn tag_of(i: *mut Integ) -> *mut u8 {
    unsafe { ptr::addr_of_mut!((*i).tag) as *mut u8 }
}

/// The packet `o` describes, built from the input `p` (the model's packet; `render` in
/// saw/F4Saw.cry).  `tag` is where wrap's new tag is; unwrap's PASS (a RETAG to DATA or ACK with
/// the zero tag) gets no tag.
fn render(p: &PqtPacket, o: &Out, tag: *const u8) -> PqtPacket {
    match o.action {
        logic::A_SAME => *p,
        logic::A_RETAG => {
            let t = if o.verdict == logic::V_PASS { PqtBytes::EMPTY } else { PqtBytes { ptr: tag, len: PQT_TAG_LEN } };
            PqtPacket { opcode: o.op, tag: t, ..*p }
        }
        _ => PqtPacket::ZERO,
    }
}

#[no_mangle]
pub extern "C" fn pqt_integ_state_size() -> usize {
    size_of::<Integ>()
}

/// SL-CRY-D008 through `logic::init`.  SL-RS-M001: missing arguments, misaligned memory, or a
/// provider without `mac`, `mac_verify`, or `wipe` give E_INVALID_ARGUMENT, memory too small
/// E_CAPACITY.  A refused call writes nothing (07-c-api §4), so no key is copied (P002).
///
/// # Safety
///
/// As pqt_integrity.h and 07-c-api require: every non-null pointer is valid for its use, a handle
/// came from a successful pqt_integ_init and its memory is still live, the provider outlives the
/// instance, and calls on one instance are not concurrent.  Null pointers are refused.
#[no_mangle]
pub unsafe extern "C" fn pqt_integ_init(
    mem: *mut c_void,
    mem_len: usize,
    ops: *const PqtCryptoOps,
    keys: *const PqtXferKeys,
    auth_failure_max: u8,
    out: *mut *mut PqtInteg,
) -> PqtStatus {
    if mem.is_null() || ops.is_null() || keys.is_null() || out.is_null() {
        return PQT_E_INVALID_ARGUMENT;
    }
    if !(mem as usize).is_multiple_of(PQT_STATE_ALIGN) {
        return PQT_E_INVALID_ARGUMENT;
    }
    if mem_len < size_of::<Integ>() {
        return PQT_E_CAPACITY;
    }
    // SAFETY: checked non-null; the provider outlives the instance (pqt_integrity.h).
    let o = unsafe { &*ops };
    if o.mac.is_none() || o.mac_verify.is_none() || o.wipe.is_none() {
        return PQT_E_INVALID_ARGUMENT;
    }
    // SAFETY: checked non-null.
    let k = unsafe { &*keys };
    let (status, st) = logic::init(&k.data_key, &k.ack_key, auth_failure_max);
    if status != logic::ST_OK {
        return status as PqtStatus;
    }
    let g = mem as *mut Integ;
    // SAFETY: mem is non-null, aligned, and at least size_of::<Integ>() octets (checked above).
    unsafe {
        ptr::write(g, Integ { ops, st, tag: [0; PQT_TAG_LEN] });
        *out = g as *mut PqtInteg;
    }
    PQT_OK
}

/// SL-CRY-D009 through `logic::wrap`.  Spans other than the tag are views of `*plain`'s; the tag
/// points into the instance.  SL-RS-M002: on any status but OK, `*wrapped` is the zero packet.
///
/// # Safety
///
/// As pqt_integrity.h and 07-c-api require: every non-null pointer is valid for its use, a handle
/// came from a successful pqt_integ_init and its memory is still live, the provider outlives the
/// instance, and calls on one instance are not concurrent.  Null pointers are refused.
#[no_mangle]
pub unsafe extern "C" fn pqt_integ_wrap(g: *mut PqtInteg, plain: *const PqtPacket, wrapped: *mut PqtPacket) -> PqtStatus {
    if g.is_null() || plain.is_null() || wrapped.is_null() {
        return PQT_E_INVALID_ARGUMENT;
    }
    // SAFETY: non-null handle from init; `plain` is read once, before `*wrapped` is written, so the
    // two may be the same packet.  The payload is only read (by the provider) for a DATA.
    let i = raw(g);
    let p = unsafe { *plain };
    let payload = if p.opcode == PQT_OP_DATA { unsafe { slice(p.payload) } } else { &[] };
    let o = logic::wrap(unsafe { &ops_of(i) }, unsafe { &(*i).st }, p.opcode, p.block, payload);
    unsafe {
        if o.action == logic::A_RETAG {
            ptr::addr_of_mut!((*i).tag).write(o.tag);
        }
        *wrapped = render(&p, &o, tag_of(i));
    }
    o.status as PqtStatus
}

/// SL-CRY-D011 through `logic::unwrap`.  On anything but PASS, `*plain` is the zero packet; on a
/// refused call `*verdict` is 0 (SL-RS-M002).  SL-RS-M004: a provider error during verification
/// returns E_CRYPTO and changes nothing.
///
/// # Safety
///
/// As pqt_integrity.h and 07-c-api require: every non-null pointer is valid for its use, a handle
/// came from a successful pqt_integ_init and its memory is still live, the provider outlives the
/// instance, and calls on one instance are not concurrent.  Null pointers are refused.
#[no_mangle]
pub unsafe extern "C" fn pqt_integ_unwrap(
    g: *mut PqtInteg,
    received: *const PqtPacket,
    plain: *mut PqtPacket,
    verdict: *mut PqtIntegVerdict,
) -> PqtStatus {
    if g.is_null() || received.is_null() || plain.is_null() || verdict.is_null() {
        return PQT_E_INVALID_ARGUMENT;
    }
    // SAFETY: non-null; `received` is read once before the outputs are written.  Payload and tag
    // are only read for an ADATA or AACK.
    let i = raw(g);
    let r = unsafe { *received };
    let tagged = r.opcode == PQT_OP_ADATA || r.opcode == PQT_OP_AACK;
    let payload = if r.opcode == PQT_OP_ADATA { unsafe { slice(r.payload) } } else { &[] };
    let tag = if tagged { unsafe { slice(r.tag) } } else { &[] };
    let o = logic::unwrap(unsafe { &ops_of(i) }, unsafe { &mut (*i).st }, r.opcode, r.block, payload, tag);
    unsafe {
        *plain = render(&r, &o, tag_of(i));
        *verdict = o.verdict;
    }
    o.status as PqtStatus
}

/// SL-CRY-D012 through `logic::note_malformed`.
///
/// # Safety
///
/// As pqt_integrity.h and 07-c-api require: every non-null pointer is valid for its use, a handle
/// came from a successful pqt_integ_init and its memory is still live, the provider outlives the
/// instance, and calls on one instance are not concurrent.  Null pointers are refused.
#[no_mangle]
pub unsafe extern "C" fn pqt_integ_note_malformed(g: *mut PqtInteg, verdict: *mut PqtIntegVerdict) -> PqtStatus {
    if g.is_null() || verdict.is_null() {
        return PQT_E_INVALID_ARGUMENT;
    }
    // SAFETY: non-null handle from init.
    let o = logic::note_malformed(unsafe { &mut (*raw(g)).st });
    unsafe { *verdict = o.verdict };
    o.status as PqtStatus
}

/// SL-CRY-D013 through `logic::wipe` (PQT-REQ-311), which overwrites both keys with the provider's
/// `wipe`; this layer also overwrites the cached tag.  A second wipe does nothing.
///
/// # Safety
///
/// As pqt_integrity.h and 07-c-api require: every non-null pointer is valid for its use, a handle
/// came from a successful pqt_integ_init and its memory is still live, the provider outlives the
/// instance, and calls on one instance are not concurrent.  Null pointers are refused.
#[no_mangle]
pub unsafe extern "C" fn pqt_integ_wipe(g: *mut PqtInteg) {
    if g.is_null() {
        return;
    }
    // SAFETY: non-null handle from init.
    let i = raw(g);
    let ops = unsafe { ops_of(i) };
    let st = unsafe { &mut (*i).st };
    if st.wiped {
        return;
    }
    logic::wipe(&ops, st);
    if let Some(w) = ops.0.wipe {
        // SAFETY: the pointer covers exactly the cached tag.
        unsafe { w(ops.0.ctx, tag_of(i) as *mut c_void, PQT_TAG_LEN) };
    }
}

struct SyncInfo(PqtComponentInfo);
// SAFETY: the info is immutable static data; its pointers are to static C strings.
unsafe impl Sync for SyncInfo {}

static INFO: SyncInfo = SyncInfo(PqtComponentInfo {
    part: c"F4".as_ptr(),
    name: c"pqt-integrity".as_ptr(),
    implementation: c"Rust, proved equal to the Cryptol model work/f4/launchbury-cryptol (logic layer)".as_ptr(),
    params: PqtBuildParams {
        api_version: PQT_API_VERSION,
        features: PQT_FEATURE_PQ,
        blksize_max: 1428,
        max_options: 16,
        tsize_max: 67_108_864,
        timeout_min_s: 1,
        timeout_max_s: 60,
        retransmit_max: 5,
        auth_failure_max: 8,
        session_table_max: 64,
        reserved: 0,
    },
});

#[no_mangle]
pub extern "C" fn pqt_integrity_info() -> *const PqtComponentInfo {
    &INFO.0
}
