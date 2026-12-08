//! The crypto provider of the nominal suite (pqt_crypto.h): ML-KEM-768
//! (libcrux), SHA-256, HKDF-SHA-256, and HMAC-SHA-256 (RustCrypto).
//!
//! This is the trusted half of `pqtftp_core::integrity::MacProvider` and
//! `pqtftp_core::handshake::Crypto`: the verified core assumes that these
//! functions compute the ideal primitives its specifications name.
//!
//! The KDF is HKDF-Expand with the input key as the pseudo-random key and
//! `label ‖ context` as the info, 32 octets out.  A KEM secret key is the
//! 2400-octet ML-KEM-768 decapsulation key, which holds the encapsulation key
//! at octets 1152 to 2336 (FIPS 203).

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use libcrux_ml_kem::mlkem768;
use pqtftp_core::handshake::Crypto;
use pqtftp_core::integrity::MacProvider;
use sha2::{Digest, Sha256};

pub struct Provider;

pub const KEM_SK_LEN: usize = 2400;
pub const KEM_PK_LEN: usize = 1184;
pub const KEM_CT_LEN: usize = 1088;

impl MacProvider for Provider {
    fn mac(&self, key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
        m.update(msg);
        m.finalize().into_bytes().into()
    }
}

impl Crypto for Provider {
    fn hash(&self, m: &[u8]) -> [u8; 32] {
        sha256(&[m])
    }

    fn kdf(&self, key: &[u8; 32], label: &[u8], ctx: &[u8]) -> [u8; 32] {
        kdf(key, label, ctx)
    }

    fn kem_encaps(&self, pk: &[u8], entropy: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
        let (ct, ss) = kem_encaps(pk, entropy);
        (ct.to_vec(), ss)
    }

    fn kem_decaps(&self, sk: &[u8], ct: &[u8]) -> [u8; 32] {
        kem_decaps(sk, ct)
    }
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn kdf(key: &[u8; 32], label: &[u8], ctx: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::from_prk(key).expect("a 32-octet PRK");
    let mut info = label.to_vec();
    info.extend_from_slice(ctx);
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out).expect("32 octets is a valid length");
    out
}

/// A key pair from a 64-octet seed: (decapsulation key, encapsulation key).
pub fn kem_keypair(seed: [u8; 64]) -> (Vec<u8>, Vec<u8>) {
    let kp = mlkem768::generate_key_pair(seed);
    (kp.private_key().as_slice().to_vec(), kp.public_key().as_slice().to_vec())
}

/// The encapsulation key a decapsulation key holds.
pub fn kem_pk_of(sk: &[u8]) -> Vec<u8> {
    sk[1152..1152 + KEM_PK_LEN].to_vec()
}

pub fn kem_encaps(pk: &[u8], entropy: &[u8; 32]) -> ([u8; KEM_CT_LEN], [u8; 32]) {
    let pk: [u8; KEM_PK_LEN] = pk.try_into().expect("a 1184-octet ML-KEM-768 key");
    let (ct, ss) = mlkem768::encapsulate(&mlkem768::MlKem768PublicKey::from(pk), *entropy);
    (*ct.as_slice(), ss)
}

/// Decapsulation never fails (implicit rejection).  A key or ciphertext of
/// the wrong length, which F2 never lets through, yields a value derived
/// from both, unrelated to any shared secret.
pub fn kem_decaps(sk: &[u8], ct: &[u8]) -> [u8; 32] {
    match (<[u8; KEM_SK_LEN]>::try_from(sk), <[u8; KEM_CT_LEN]>::try_from(ct)) {
        (Ok(sk), Ok(ct)) => mlkem768::decapsulate(
            &mlkem768::MlKem768PrivateKey::from(sk),
            &mlkem768::MlKem768Ciphertext::from(ct),
        ),
        _ => sha256(&[b"pqtftp malformed decapsulation", sk, ct]),
    }
}
