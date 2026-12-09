"""The crypto provider (pqt_crypto.h): sizes fixed by suite 1, behavior abstract.

`CryptoOps` is the interface every part calls, mirroring pqt_crypto_ops.
`RefCrypto` is one concrete instantiation of it:

  hash      SHA-256                                   (as the nominal suite)
  kdf       HKDF-SHA-256, info = LP(label) || context  (as the nominal suite)
  mac       HMAC-SHA-256                              (as the nominal suite)
  KEM       a STAND-IN for ML-KEM-768: X25519, with keys and ciphertexts
            padded deterministically to ML-KEM-768's sizes
  signature a STAND-IN for SLH-DSA-SHA2-128s: Ed25519, padded to 7856 octets

The two stand-ins are classical, not post-quantum.  They are here so that the
parts run end to end, with the right sizes and the properties the design
relies on: KEM decapsulation never fails (implicit rejection, PQT-REQ-304) and
yields an unrelated secret for a tampered ciphertext, and encapsulation is a
function of (pk, entropy).  Replace them with real ML-KEM / SLH-DSA bindings
for anything but modelling and testing.  The suite's sizes are the C API's.
"""

import hashlib
import hmac

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SUITE_V1 = 1
KEM_PK_LEN = 1184
KEM_SK_LEN = 2400
KEM_CT_LEN = 1088
KEM_SS_LEN = 32
KEM_ENTROPY_LEN = 32
SIG_VK_LEN = 32
SIG_LEN = 7856
HASH_LEN = 32
KEY_LEN = 32
TAG_LEN = 32
HS_NONCE_LEN = 32
SID_LEN = 8
XFER_NONCE_LEN = 16


def lp(b: bytes) -> bytes:
    return len(b).to_bytes(2, "big") + b


class CryptoOps:
    """pqt_crypto_ops.  Messages are passed already concatenated."""

    def kem_encaps(self, pk: bytes, entropy: bytes):  # -> (ct, ss)
        raise NotImplementedError

    def kem_decaps(self, ct: bytes) -> bytes:
        raise NotImplementedError

    def hash(self, msg: bytes) -> bytes:
        raise NotImplementedError

    def hash_init(self):
        raise NotImplementedError

    def kdf(self, key: bytes, label: bytes, context: bytes = b"") -> bytes:
        raise NotImplementedError

    def mac(self, key: bytes, msg: bytes) -> bytes:
        raise NotImplementedError

    def mac_verify(self, key: bytes, msg: bytes, tag: bytes) -> bool:
        raise NotImplementedError

    def sig_verify(self, vk: bytes, msg: bytes, sig: bytes) -> bool:
        raise NotImplementedError

    def wipe(self, buf: bytearray) -> None:
        for i in range(len(buf)):
            buf[i] = 0


def _expand(tag: bytes, seed: bytes, n: int) -> bytes:
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(tag + i.to_bytes(4, "big") + seed).digest()
        i += 1
    return out[:n]


def _raw(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class RefCrypto(CryptoOps):
    """Reference instantiation.  `kem_sk`, when given, is the secret key that
    kem_decaps uses (a responder's provider is configured with skS)."""

    def __init__(self, kem_sk: bytes = None):
        self._kem_sk = kem_sk

    # -- hash, KDF, MAC ---------------------------------------------------

    def hash(self, msg: bytes) -> bytes:
        return hashlib.sha256(msg).digest()

    def hash_init(self):
        return hashlib.sha256()

    def kdf(self, key: bytes, label: bytes, context: bytes = b"") -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=None,
                    info=lp(label) + context).derive(key)

    def mac(self, key: bytes, msg: bytes) -> bytes:
        return hmac.new(key, msg, hashlib.sha256).digest()

    def mac_verify(self, key: bytes, msg: bytes, tag: bytes) -> bool:
        return hmac.compare_digest(self.mac(key, msg), tag)   # PQT-REQ-406

    # -- KEM stand-in -----------------------------------------------------

    @staticmethod
    def _kem_priv(sk: bytes) -> x25519.X25519PrivateKey:
        return x25519.X25519PrivateKey.from_private_bytes(
            hashlib.sha256(b"pqt-ref kem sk" + sk).digest())

    @staticmethod
    def kem_public_key(sk: bytes) -> bytes:
        pub = _raw(RefCrypto._kem_priv(sk).public_key())
        return pub + _expand(b"pqt-ref kem pk", pub, KEM_PK_LEN - 32)

    @staticmethod
    def _dh(priv: x25519.X25519PrivateKey, pub32: bytes) -> bytes:
        try:
            return priv.exchange(x25519.X25519PublicKey.from_public_bytes(pub32))
        except ValueError:            # a low-order point: still no failure
            return bytes(32)

    @staticmethod
    def _ss(dh: bytes, pk: bytes, ct: bytes) -> bytes:
        return hashlib.sha256(b"pqt-ref kem ss" + dh + hashlib.sha256(pk).digest()
                              + ct).digest()

    def kem_encaps(self, pk: bytes, entropy: bytes):
        assert len(pk) == KEM_PK_LEN and len(entropy) == KEM_ENTROPY_LEN
        eph = x25519.X25519PrivateKey.from_private_bytes(
            hashlib.sha256(b"pqt-ref kem e" + entropy).digest())
        epub = _raw(eph.public_key())
        ct = epub + _expand(b"pqt-ref kem ct", epub, KEM_CT_LEN - 32)
        return ct, self._ss(self._dh(eph, pk[:32]), pk, ct)

    def kem_decaps(self, ct: bytes) -> bytes:
        assert self._kem_sk is not None, "provider has no KEM secret key"
        return self.kem_decaps_with(self._kem_sk, ct)

    @classmethod
    def kem_decaps_with(cls, sk: bytes, ct: bytes) -> bytes:
        assert len(ct) == KEM_CT_LEN
        # Implicit rejection: any ciphertext gives a secret; a tampered one an
        # unrelated secret, since ss binds every octet of ct.
        return cls._ss(cls._dh(cls._kem_priv(sk), ct[:32]),
                       cls.kem_public_key(sk), ct)

    # -- signature stand-in -----------------------------------------------

    @staticmethod
    def _sig_priv(sk: bytes) -> ed25519.Ed25519PrivateKey:
        return ed25519.Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(b"pqt-ref sig sk" + sk).digest())

    @staticmethod
    def sig_public_key(sk: bytes) -> bytes:
        return _raw(RefCrypto._sig_priv(sk).public_key())

    @staticmethod
    def sign(sk: bytes, msg: bytes) -> bytes:
        s = RefCrypto._sig_priv(sk).sign(msg)
        return s + _expand(b"pqt-ref sig pad", s, SIG_LEN - 64)

    def sig_verify(self, vk: bytes, msg: bytes, sig: bytes) -> bool:
        if len(vk) != SIG_VK_LEN or len(sig) != SIG_LEN:
            return False
        s = sig[:64]
        if sig[64:] != _expand(b"pqt-ref sig pad", s, SIG_LEN - 64):
            return False
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(vk).verify(s, msg)
            return True
        except Exception:
            return False
