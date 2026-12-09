//! A verified TFTP core for the NDIST 2026 PQ-TFTP exercise: the codec (F2)
//! and the transfer machine with its negotiation (F1), written in Verus.
#![allow(unused_parens, unused_imports)]

pub mod codec;
pub mod negotiate;
pub mod machine;
pub mod integrity;
pub mod pq;
pub mod handshake;
