"""PQ-TFTP: a Python reference model of all six parts of the NDIST 2026
post-quantum-authenticated TFTP firmware updater.

  codec       F2  packet and option codec
  transfer    F1  transfer machine, TID check, request decision, OACK check
  handshake   F3  PQ session handshake, initiator and responder
  integrity   F4  per-block integrity layer
  acceptance  F5  firmware acceptance policy
  update      F6  boot control record, boot selection, update agent
  crypto          the crypto provider interface and a reference instantiation
  endpoint        the driver composition of F1 with F4 (07-c-api.md section 8)
"""

from . import acceptance, codec, common, crypto, endpoint, handshake, integrity, transfer, update

__all__ = ["acceptance", "codec", "common", "crypto", "endpoint", "handshake",
           "integrity", "transfer", "update"]
