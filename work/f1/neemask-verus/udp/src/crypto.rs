//! The crypto provider: HMAC-SHA-256, the MAC of the nominal suite
//! (pqt_crypto.h).
//!
//! This is the trusted half of `pqtftp_core::integrity::MacProvider`: the
//! verified core assumes that `mac` computes the ideal MAC `spec_mac`, and
//! HMAC-SHA-256 from RustCrypto is what stands in for it.

use hmac::{Hmac, Mac};
use pqtftp_core::integrity::MacProvider;
use sha2::Sha256;

pub struct HmacSha256;

impl MacProvider for HmacSha256 {
    fn mac(&self, key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
        m.update(msg);
        m.finalize().into_bytes().into()
    }
}

/// SHA-256, the suite's hash.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}
