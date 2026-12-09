//! The crypto provider (`pqt_crypto.h`): sizes fixed by suite 1, behavior
//! abstract.
//!
//! [`CryptoOps`] is the interface every part calls.  [`RefCrypto`] is one
//! instantiation of it:
//!
//! | operation | instantiation |
//! |---|---|
//! | hash | SHA-256 (as the nominal suite) |
//! | kdf | HKDF-SHA-256, info = LP(label) ‖ context (as the nominal suite) |
//! | mac | HMAC-SHA-256 (as the nominal suite) |
//! | KEM | a **stand-in** for ML-KEM-768: X25519, padded to ML-KEM-768's sizes |
//! | signature | a **stand-in** for SLH-DSA-SHA2-128s: Ed25519, padded to 7856 octets |
//!
//! The two stand-ins are classical, not post-quantum.  They keep the
//! properties the design relies on: decapsulation never fails (implicit
//! rejection, PQT-REQ-304) and gives an unrelated secret for a tampered
//! ciphertext, and encapsulation is a function of (pk, entropy).  Replace them
//! with real ML-KEM and SLH-DSA for anything but modelling and testing.
//!
//! The constructions are octet for octet those of the Python model's
//! `RefCrypto`, so the two implementations can be compared directly.

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::common::{PqtError, Result};

pub const SUITE_V1: u8 = 1;
pub const KEM_PK_LEN: usize = 1184;
pub const KEM_SK_LEN: usize = 2400;
pub const KEM_CT_LEN: usize = 1088;
pub const KEM_SS_LEN: usize = 32;
pub const KEM_ENTROPY_LEN: usize = 32;
pub const SIG_VK_LEN: usize = 32;
pub const SIG_LEN: usize = 7856;
pub const HASH_LEN: usize = 32;
pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 32;
pub const HS_NONCE_LEN: usize = 32;
pub const SID_LEN: usize = 8;
pub const XFER_NONCE_LEN: usize = 16;

pub type Key = [u8; KEY_LEN];
pub type Digest32 = [u8; HASH_LEN];

/// `LP(x) = be16(len x) ‖ x`.
pub fn lp(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

/// An incremental hash, for payloads that do not fit in memory.
pub trait IncHash {
    fn update(&mut self, chunk: &[u8]);
    fn finish(self: Box<Self>) -> Digest32;
}

/// `pqt_crypto_ops`.  Messages are passed already concatenated.
pub trait CryptoOps {
    /// Encapsulate to `pk` with exactly this entropy: (ciphertext, secret).
    fn kem_encaps(&self, pk: &[u8], entropy: &[u8]) -> Result<(Vec<u8>, Key)>;
    /// Decapsulate under the secret key this provider was configured with.
    fn kem_decaps(&self, ct: &[u8]) -> Result<Key>;
    fn hash(&self, msg: &[u8]) -> Digest32;
    fn hash_init(&self) -> Box<dyn IncHash>;
    fn kdf(&self, key: &[u8], label: &[u8], context: &[u8]) -> Key;
    fn mac(&self, key: &[u8], msg: &[u8]) -> [u8; TAG_LEN];
    /// Constant time in where the tags differ (PQT-REQ-406).
    fn mac_verify(&self, key: &[u8], msg: &[u8], tag: &[u8]) -> bool;
    fn sig_verify(&self, vk: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}

fn sha256(parts: &[&[u8]]) -> Digest32 {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn expand(tag: &[u8], seed: &[u8], n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 32);
    let mut i: u32 = 0;
    while out.len() < n {
        out.extend_from_slice(&sha256(&[tag, &i.to_be_bytes(), seed]));
        i += 1;
    }
    out.truncate(n);
    out
}

struct Sha256State(Sha256);

impl IncHash for Sha256State {
    fn update(&mut self, chunk: &[u8]) {
        self.0.update(chunk);
    }
    fn finish(self: Box<Self>) -> Digest32 {
        self.0.finalize().into()
    }
}

/// The reference instantiation.  `kem_sk`, when given, is the secret key
/// `kem_decaps` uses: a responder's provider is configured with skS.
#[derive(Default, Clone)]
pub struct RefCrypto {
    kem_sk: Option<Vec<u8>>,
}

impl RefCrypto {
    pub fn new() -> RefCrypto {
        RefCrypto { kem_sk: None }
    }

    pub fn with_kem_sk(sk: &[u8]) -> RefCrypto {
        RefCrypto { kem_sk: Some(sk.to_vec()) }
    }

    fn kem_priv(sk: &[u8]) -> StaticSecret {
        StaticSecret::from(sha256(&[b"pqt-ref kem sk", sk]))
    }

    fn dh(sk: &StaticSecret, pub32: &[u8]) -> [u8; 32] {
        let mut p = [0u8; 32];
        p.copy_from_slice(&pub32[..32]);
        // A low-order point gives the all-zero secret: still no failure.
        *sk.diffie_hellman(&PublicKey::from(p)).as_bytes()
    }

    fn ss(dh: &[u8], pk: &[u8], ct: &[u8]) -> Key {
        sha256(&[b"pqt-ref kem ss", dh, &sha256(&[pk]), ct])
    }

    /// `PK(sk)` for a KEM secret key.
    pub fn kem_public_key(sk: &[u8]) -> Vec<u8> {
        let pubk = PublicKey::from(&Self::kem_priv(sk)).to_bytes();
        let mut pk = pubk.to_vec();
        pk.extend(expand(b"pqt-ref kem pk", &pubk, KEM_PK_LEN - 32));
        pk
    }

    /// `KEM_DEC(sk, ct)`.  Implicit rejection: any ciphertext gives a secret,
    /// and a tampered one an unrelated secret, since ss binds every octet.
    pub fn kem_decaps_with(sk: &[u8], ct: &[u8]) -> Result<Key> {
        if ct.len() != KEM_CT_LEN {
            return Err(PqtError::InvalidArgument);
        }
        let d = Self::dh(&Self::kem_priv(sk), ct);
        Ok(Self::ss(&d, &Self::kem_public_key(sk), ct))
    }

    fn sig_priv(sk: &[u8]) -> SigningKey {
        SigningKey::from_bytes(&sha256(&[b"pqt-ref sig sk", sk]))
    }

    /// `PK(sk)` for a signing key.
    pub fn sig_public_key(sk: &[u8]) -> Vec<u8> {
        Self::sig_priv(sk).verifying_key().to_bytes().to_vec()
    }

    /// `SIG(sk, msg)`.
    pub fn sign(sk: &[u8], msg: &[u8]) -> Vec<u8> {
        let s = Self::sig_priv(sk).sign(msg).to_bytes();
        let mut out = s.to_vec();
        out.extend(expand(b"pqt-ref sig pad", &s, SIG_LEN - 64));
        out
    }
}

impl CryptoOps for RefCrypto {
    fn kem_encaps(&self, pk: &[u8], entropy: &[u8]) -> Result<(Vec<u8>, Key)> {
        if pk.len() != KEM_PK_LEN || entropy.len() != KEM_ENTROPY_LEN {
            return Err(PqtError::InvalidArgument);
        }
        let eph = StaticSecret::from(sha256(&[b"pqt-ref kem e", entropy]));
        let epub = PublicKey::from(&eph).to_bytes();
        let mut ct = epub.to_vec();
        ct.extend(expand(b"pqt-ref kem ct", &epub, KEM_CT_LEN - 32));
        let ss = Self::ss(&Self::dh(&eph, pk), pk, &ct);
        Ok((ct, ss))
    }

    fn kem_decaps(&self, ct: &[u8]) -> Result<Key> {
        match &self.kem_sk {
            Some(sk) => Self::kem_decaps_with(sk, ct),
            None => Err(PqtError::Crypto),
        }
    }

    fn hash(&self, msg: &[u8]) -> Digest32 {
        sha256(&[msg])
    }

    fn hash_init(&self) -> Box<dyn IncHash> {
        Box::new(Sha256State(Sha256::new()))
    }

    fn kdf(&self, key: &[u8], label: &[u8], context: &[u8]) -> Key {
        let mut info = lp(label);
        info.extend_from_slice(context);
        let mut out = [0u8; KEY_LEN];
        Hkdf::<Sha256>::new(None, key)
            .expand(&info, &mut out)
            .expect("32 octets is a valid HKDF-SHA-256 length");
        out
    }

    fn mac(&self, key: &[u8], msg: &[u8]) -> [u8; TAG_LEN] {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key");
        m.update(msg);
        m.finalize().into_bytes().into()
    }

    fn mac_verify(&self, key: &[u8], msg: &[u8], tag: &[u8]) -> bool {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key");
        m.update(msg);
        m.verify_slice(tag).is_ok() // constant time
    }

    fn sig_verify(&self, vk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        if vk.len() != SIG_VK_LEN || sig.len() != SIG_LEN {
            return false;
        }
        if sig[64..] != expand(b"pqt-ref sig pad", &sig[..64], SIG_LEN - 64)[..] {
            return false;
        }
        let vk: [u8; 32] = vk.try_into().unwrap();
        let s: [u8; 64] = sig[..64].try_into().unwrap();
        match VerifyingKey::from_bytes(&vk) {
            Ok(k) => k.verify(msg, &ed25519_dalek::Signature::from_bytes(&s)).is_ok(),
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    //! Known answers, computed by the Python model's `RefCrypto`: the two
    //! implementations produce the same octets.
    use super::*;

    fn h(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn matches_the_python_reference_provider() {
        let c = RefCrypto::new();
        assert_eq!(h(&c.hash(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(
            h(&c.kdf(&[b'K'; 32], b"PQT-v1 data", b"ctx")),
            "98f931314fe74697a50851de3c4fc30542d058ef8cf3e4cb2b13c9d33c3b6136"
        );
        assert_eq!(h(&c.mac(&[b'K'; 32], b"msg")), "6d8a81f28468ddb1d69b6582921d46c7a6e8e84ba34799c3e3befdb3a213865b");
        let sk = [b'S'; KEM_SK_LEN];
        let pk = RefCrypto::kem_public_key(&sk);
        assert_eq!(h(&c.hash(&pk)), "af019336a84e0c1b3693c1c037ba9ef3eb0c61c271a5b9af65b0dadb01d0d672");
        let (ct, ss) = c.kem_encaps(&pk, &[b'E'; 32]).unwrap();
        assert_eq!(h(&c.hash(&ct)), "d155d2157d41345be7bfe5a7ff95968fc7fe80b5e45c6a8dfeff0564e70f3e66");
        assert_eq!(h(&ss), "bf395afbfe8eccc508e2c9f7ce9151c15d68a19fda33f59cc29f7b19b00d05d9");
        assert_eq!(RefCrypto::kem_decaps_with(&sk, &ct).unwrap(), ss);
        let vsk = [b'V'; 64];
        assert_eq!(h(&RefCrypto::sig_public_key(&vsk)), "1726627a71f55348c98da6d485571ae9bc13c514f7d42520f4c3391c74b3b5be");
        let sig = RefCrypto::sign(&vsk, b"hello");
        assert_eq!(h(&c.hash(&sig)), "90bdf395b0835f3f1447a14c7742b5696f43f5803fb81d0c164775e1128c630f");
        assert!(c.sig_verify(&RefCrypto::sig_public_key(&vsk), b"hello", &sig));
        assert!(!c.sig_verify(&RefCrypto::sig_public_key(&vsk), b"hellp", &sig));
    }

    #[test]
    fn a_tampered_ciphertext_decapsulates_to_an_unrelated_secret() {
        let c = RefCrypto::new();
        let sk = [b'S'; KEM_SK_LEN];
        let (mut ct, ss) = c.kem_encaps(&RefCrypto::kem_public_key(&sk), &[b'E'; 32]).unwrap();
        ct[KEM_CT_LEN - 1] ^= 1;
        assert_ne!(RefCrypto::kem_decaps_with(&sk, &ct).unwrap(), ss);
    }
}
