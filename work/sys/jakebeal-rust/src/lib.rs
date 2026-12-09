//! PQ-TFTP: a Rust port of the Python reference model of all six parts of the
//! NDIST 2026 post-quantum-authenticated TFTP firmware updater.
//!
//! | module | part |
//! |---|---|
//! | [`codec`] | F2: packet and option codec |
//! | [`transfer`] | F1: transfer machine, TID check, request decision, OACK check |
//! | [`handshake`] | F3: PQ session handshake, initiator and responder |
//! | [`integrity`] | F4: per-block integrity layer |
//! | [`acceptance`] | F5: firmware acceptance policy |
//! | [`update`] | F6: boot control record, boot selection, update agent |
//! | [`crypto`] | the crypto provider interface and a reference instantiation |
//! | [`endpoint`] | F1 composed with F4, as the driver loop of 07-c-api.md §8 runs them |

pub mod acceptance;
pub mod codec;
pub mod common;
pub mod crypto;
pub mod endpoint;
pub mod handshake;
pub mod integrity;
pub mod transfer;
pub mod update;
