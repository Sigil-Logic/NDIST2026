//! A crypto provider for tests: a stand-in MAC (four FNV-1a lanes, 32 octets; not a MAC), its
//! constant-time verification, and a wipe.  Every other operation is absent, as F4 needs only
//! these three.  The same stand-in as inst/Octets65464.cry would not matter: tests compare the
//! implementation with itself through this provider, never with Cryptol's values.

use crate::abi::*;
use core::ffi::c_void;

const SEEDS: [u64; 4] = [0xcbf29ce484222325, 0x9e3779b97f4a7c15, 0xc2b2ae3d27d4eb4f, 0x165667b19e3779f9];

/// The stand-in MAC of key ‖ the concatenation of `msg`.
pub fn standin_mac(key: &[u8], msg: &[&[u8]]) -> [u8; PQT_TAG_LEN] {
    let mut out = [0u8; PQT_TAG_LEN];
    for (lane, seed) in SEEDS.iter().enumerate() {
        let mut h = *seed;
        for b in key.iter().chain(msg.iter().flat_map(|m| m.iter())) {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= h >> 29;
        h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
        h ^= h >> 32;
        out[lane * 8..lane * 8 + 8].copy_from_slice(&h.to_be_bytes());
    }
    out
}

/// The tag F4 should put on DATA (payload Some) or ACK (payload None).
pub fn expected_tag(key: &[u8; PQT_KEY_LEN], block: u16, payload: Option<&[u8]>) -> [u8; PQT_TAG_LEN] {
    let be = block.to_be_bytes();
    match payload {
        Some(p) => standin_mac(key, &[&be, p]),
        None => standin_mac(key, &[&be]),
    }
}

unsafe fn parts<'a>(msg: PqtParts) -> Vec<&'a [u8]> {
    let ps = unsafe { core::slice::from_raw_parts(msg.part, msg.count) };
    ps.iter()
        .map(|b| if b.len == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(b.ptr, b.len) } })
        .collect()
}

unsafe extern "C" fn mac(_ctx: *mut c_void, key: *const u8, msg: PqtParts, tag_out: *mut u8) -> PqtStatus {
    let k = unsafe { core::slice::from_raw_parts(key, PQT_KEY_LEN) };
    let t = standin_mac(k, &unsafe { parts(msg) });
    unsafe { core::ptr::copy_nonoverlapping(t.as_ptr(), tag_out, PQT_TAG_LEN) };
    PQT_OK
}

unsafe extern "C" fn mac_verify(_ctx: *mut c_void, key: *const u8, msg: PqtParts, tag: *const u8, valid: *mut PqtFlag) -> PqtStatus {
    let k = unsafe { core::slice::from_raw_parts(key, PQT_KEY_LEN) };
    let t = standin_mac(k, &unsafe { parts(msg) });
    let given = unsafe { core::slice::from_raw_parts(tag, PQT_TAG_LEN) };
    let mut diff = 0u8; // constant time: no early exit (PQT-REQ-406)
    for i in 0..PQT_TAG_LEN {
        diff |= t[i] ^ given[i];
    }
    unsafe { *valid = (diff == 0) as u8 };
    PQT_OK
}

unsafe extern "C" fn wipe(_ctx: *mut c_void, p: *mut c_void, len: usize) {
    let p = p as *mut u8;
    for i in 0..len {
        unsafe { core::ptr::write_volatile(p.add(i), 0) };
    }
}

unsafe extern "C" fn failing_mac(_: *mut c_void, _: *const u8, _: PqtParts, _: *mut u8) -> PqtStatus {
    PQT_E_CRYPTO
}

unsafe extern "C" fn failing_verify(_: *mut c_void, _: *const u8, _: PqtParts, _: *const u8, _: *mut PqtFlag) -> PqtStatus {
    PQT_E_CRYPTO
}

const fn table(
    mac: unsafe extern "C" fn(*mut c_void, *const u8, PqtParts, *mut u8) -> PqtStatus,
    mac_verify: unsafe extern "C" fn(*mut c_void, *const u8, PqtParts, *const u8, *mut PqtFlag) -> PqtStatus,
) -> PqtCryptoOps {
    PqtCryptoOps {
        ctx: core::ptr::null_mut(),
        kem_encaps: None,
        kem_decaps: None,
        hash: None,
        hash_init: None,
        hash_update: None,
        hash_final: None,
        kdf: None,
        mac: Some(mac),
        mac_verify: Some(mac_verify),
        sig_verify: None,
        wipe: Some(wipe),
    }
}

struct Static(PqtCryptoOps);
// SAFETY: the tables are immutable; their context pointer is null and never used.
unsafe impl Sync for Static {}

static PROVIDER: Static = Static(table(mac, mac_verify));
static FAILING: Static = Static(table(failing_mac, failing_verify));

/// The provider tests use.  Static, so it outlives every instance, as pqt_integrity.h requires.
pub fn provider() -> &'static PqtCryptoOps {
    &PROVIDER.0
}

/// A provider whose MAC operations fail, for SL-RS-M002 and M004.
pub fn failing_provider() -> &'static PqtCryptoOps {
    &FAILING.0
}
