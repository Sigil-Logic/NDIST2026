//! F4: the per-block integrity layer (`pqt_integrity.h`; 06-design.md
//! D-F4-1..3).
//!
//! ```text
//! ADATA tag = MAC(Kdata, be16(block) ‖ payload)
//! AACK tag  = MAC(Kack,  be16(block))
//! ```

use std::rc::Rc;

use crate::codec::{AACK, ACK, ADATA, DATA, Packet};
use crate::common::{BuildParams, ComponentInfo, IMPLEMENTATION, PqtError, Result, require};
use crate::crypto::{CryptoOps, Key};
use crate::handshake::XferKeys;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Pass = 1,
    Drop = 2,
    Abort = 3,
}

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Drop => "DROP",
            Verdict::Abort => "ABORT",
        }
    }
}

pub struct Integ {
    ops: Rc<dyn CryptoOps>,
    data_key: Key,
    ack_key: Key,
    auth_failure_max: u8,
    failures: u32,
    /// After ABORT or a wipe every call is PQT_E_STATE.
    dead: bool,
}

impl Integ {
    /// `pqt_integ_init`.  The keys are copied; the caller wipes its own copy.
    pub fn new(ops: Rc<dyn CryptoOps>, keys: &XferKeys, auth_failure_max: u8) -> Integ {
        Integ {
            ops,
            data_key: keys.data_key,
            ack_key: keys.ack_key,
            auth_failure_max,
            failures: 0,
            dead: false,
        }
    }

    /// `pqt_integ_wrap`: DATA to ADATA, ACK to AACK, anything else unchanged.
    pub fn wrap(&self, plain: &Packet) -> Result<Packet> {
        require(!self.dead, PqtError::State)?;
        let blk = plain.block.to_be_bytes();
        Ok(match plain.opcode {
            DATA => {
                let mut msg = blk.to_vec();
                msg.extend_from_slice(&plain.payload);
                Packet {
                    opcode: ADATA,
                    block: plain.block,
                    payload: plain.payload.clone(),
                    tag: self.ops.mac(&self.data_key, &msg).to_vec(),
                    ..Default::default()
                }
            }
            ACK => Packet {
                opcode: AACK,
                block: plain.block,
                tag: self.ops.mac(&self.ack_key, &blk).to_vec(),
                ..Default::default()
            },
            _ => plain.clone(),
        })
    }

    /// `pqt_integ_unwrap`: the verdict, and on PASS the packet F1 sees.
    pub fn unwrap(&mut self, received: &Packet) -> Result<(Verdict, Option<Packet>)> {
        require(!self.dead, PqtError::State)?;
        let blk = received.block.to_be_bytes();
        match received.opcode {
            ADATA => {
                let mut msg = blk.to_vec();
                msg.extend_from_slice(&received.payload);
                if self.ops.mac_verify(&self.data_key, &msg, &received.tag) {
                    return Ok((Verdict::Pass, Some(Packet::data(received.block, received.payload.clone()))));
                }
                Ok((self.fail(), None))
            }
            AACK => {
                if self.ops.mac_verify(&self.ack_key, &blk, &received.tag) {
                    return Ok((Verdict::Pass, Some(Packet::ack(received.block))));
                }
                Ok((self.fail(), None))
            }
            DATA | ACK => Ok((self.fail(), None)), // forgery or downgrade (PQT-REQ-309)
            _ => Ok((Verdict::Pass, Some(received.clone()))), // ERROR, OACK, and the rest
        }
    }

    /// `pqt_integ_note_malformed`.
    pub fn note_malformed(&mut self) -> Result<Verdict> {
        require(!self.dead, PqtError::State)?;
        Ok(self.fail())
    }

    fn fail(&mut self) -> Verdict {
        self.failures += 1;
        if self.failures >= self.auth_failure_max as u32 {
            self.wipe();
            return Verdict::Abort;
        }
        Verdict::Drop
    }

    pub fn is_dead(&self) -> bool {
        self.dead
    }

    /// `pqt_integ_wipe` (PQT-REQ-311).
    pub fn wipe(&mut self) {
        self.data_key.fill(0);
        self.ack_key.fill(0);
        self.dead = true;
    }
}

pub fn info() -> ComponentInfo {
    ComponentInfo { part: "F4", name: "pqt-integrity", implementation: IMPLEMENTATION, params: BuildParams::reference(0) }
}
