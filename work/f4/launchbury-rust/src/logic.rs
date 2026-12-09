//! The F4 logic: safe Rust with no pointers and no C types, written to follow F4.cry definition by
//! definition.  `saw/` proves each function here equal to the model's (SL-CRY-D008..D013), with
//! the MAC left uninterpreted; lib.rs is the thin C-ABI layer around it, which is tested, not proved.
//!
//! This file must stand alone (no `crate::` paths): `saw/f4_saw.rs` includes it with `#[path]`.
//!
//! The model returns a packet; this code returns what to do with the input packet instead (`Out`:
//! no packet, the input unchanged, or the input with a new opcode and tag), because the input's
//! other fields stay in the caller's buffers.  The proofs show that the packet this describes is
//! the model's packet (`render` in saw/F4Saw.cry).

pub const OP_DATA: u16 = 3;
pub const OP_ACK: u16 = 4;
pub const OP_ADATA: u16 = 0x4144;
pub const OP_AACK: u16 = 0x4141;

// Status and verdict values, as in pqt_common.h and pqt_integrity.h.
pub const ST_OK: u8 = 0;
pub const ST_E_INVALID_ARGUMENT: u8 = 1;
pub const ST_E_STATE: u8 = 3;
pub const ST_E_CRYPTO: u8 = 5;
pub const V_NONE: u8 = 0;
pub const V_PASS: u8 = 1;
pub const V_DROP: u8 = 2;
pub const V_ABORT: u8 = 3;

// What happens to the input packet.
pub const A_NONE: u8 = 0; // no packet (the model's noPacket)
pub const A_SAME: u8 = 1; // the input, unchanged
pub const A_RETAG: u8 = 2; // the input with opcode `op` and tag `tag` (zero: no tag)

/// SL-CRY-D007, the model's `State`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub kdata: [u8; 32],
    pub kack: [u8; 32],
    pub maxf: u8,
    pub fails: u8,
    pub aborted: bool,
    pub wiped: bool,
}

/// A call's status, verdict, and output packet (as an action on the input).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Out {
    pub status: u8,
    pub verdict: u8,
    pub action: u8,
    pub op: u16,
    pub tag: [u8; 32],
}

/// The crypto provider, as F4 uses it.  `mac_data` is MAC(k, be16(b) ‖ payload) and `mac_ack` is
/// MAC(k, be16(b)) (D-F4-1); each returns false if the provider fails.
///
/// `Payload` is opaque to this file: the logic has no operation on it but passing a reference to
/// the provider, so the Rust typechecker shows the logic never reads, measures, or compares a
/// payload, as Cryptol's does for the model (F4Params.cry).  README.md, "Proof", uses this to carry
/// the SAW proofs from small payloads to every size.  `verify_*` returns 1 if
/// `tag` (32 octets) is that MAC, 0 if not, anything else if the provider fails.  `wipe` overwrites
/// a key.  In the proofs these are assumed specifications in terms of the model's `mac`.
pub trait Provider {
    type Payload: ?Sized;
    fn mac_data(&self, key: &[u8; 32], block: u16, payload: &Self::Payload, out: &mut [u8; 32]) -> bool;
    fn mac_ack(&self, key: &[u8; 32], block: u16, out: &mut [u8; 32]) -> bool;
    fn verify_data(&self, key: &[u8; 32], block: u16, payload: &Self::Payload, tag: &[u8]) -> u8;
    fn verify_ack(&self, key: &[u8; 32], block: u16, tag: &[u8]) -> u8;
    fn wipe(&self, key: &mut [u8; 32]);
}

fn out(status: u8, verdict: u8, action: u8, op: u16, tag: [u8; 32]) -> Out {
    Out { status, verdict, action, op, tag }
}

/// The model's `live`.
pub fn live(s: &State) -> bool {
    !s.aborted && !s.wiped
}

/// The model's `refused`.
fn refused() -> Out {
    out(ST_E_STATE, V_NONE, A_NONE, 0, [0; 32])
}

/// A provider failure (SL-RS-M004): not in the model, whose MAC cannot fail.
fn crypto_error() -> Out {
    out(ST_E_CRYPTO, V_NONE, A_NONE, 0, [0; 32])
}

/// PQT-PAR-07, tolerated authentication failures: a ceiling, reference value 8.
pub const PQT_PAR_07: u8 = 8;

/// SL-CRY-D008, `init`.  SL-CRY-M001, M002: 0 and values above PQT-PAR-07 are refused.
pub fn init(kd: &[u8; 32], ka: &[u8; 32], m: u8) -> (u8, State) {
    if m == 0 || m > PQT_PAR_07 {
        (ST_E_INVALID_ARGUMENT, State { kdata: [0; 32], kack: [0; 32], maxf: 0, fails: 0, aborted: false, wiped: true })
    } else {
        (ST_OK, State { kdata: *kd, kack: *ka, maxf: m, fails: 0, aborted: false, wiped: false })
    }
}

/// SL-CRY-D009, `wrap`.  The state does not change.
pub fn wrap<P: Provider>(pr: &P, s: &State, op: u16, block: u16, payload: &P::Payload) -> Out {
    if !live(s) {
        return refused();
    }
    let mut t = [0u8; 32];
    if op == OP_DATA {
        if !pr.mac_data(&s.kdata, block, payload, &mut t) {
            return crypto_error();
        }
        out(ST_OK, V_NONE, A_RETAG, OP_ADATA, t)
    } else if op == OP_ACK {
        if !pr.mac_ack(&s.kack, block, &mut t) {
            return crypto_error();
        }
        out(ST_OK, V_NONE, A_RETAG, OP_AACK, t)
    } else {
        out(ST_OK, V_NONE, A_SAME, 0, [0; 32])
    }
}

/// SL-CRY-D010, `failure`.
fn failure(s: &mut State) -> Out {
    let f = s.fails.wrapping_add(1);
    s.fails = f;
    s.aborted = f == s.maxf;
    out(ST_OK, if f == s.maxf { V_ABORT } else { V_DROP }, A_NONE, 0, [0; 32])
}

fn pass(op: u16) -> Out {
    out(ST_OK, V_PASS, A_RETAG, op, [0; 32])
}

/// SL-CRY-D011, `unwrap`.  A tag that is not 32 octets does not verify (SL-RS-M003; the model's
/// tags are all 32 octets).
pub fn unwrap<P: Provider>(pr: &P, s: &mut State, op: u16, block: u16, payload: &P::Payload, tag: &[u8]) -> Out {
    if !live(s) {
        return refused();
    }
    if op == OP_ADATA {
        if tag.len() != 32 {
            return failure(s);
        }
        match pr.verify_data(&s.kdata, block, payload, tag) {
            1 => pass(OP_DATA),
            0 => failure(s),
            _ => crypto_error(),
        }
    } else if op == OP_AACK {
        if tag.len() != 32 {
            return failure(s);
        }
        match pr.verify_ack(&s.kack, block, tag) {
            1 => pass(OP_ACK),
            0 => failure(s),
            _ => crypto_error(),
        }
    } else if op == OP_DATA || op == OP_ACK {
        failure(s)
    } else {
        out(ST_OK, V_PASS, A_SAME, 0, [0; 32])
    }
}

/// SL-CRY-D012, `noteMalformed`.
pub fn note_malformed(s: &mut State) -> Out {
    if !live(s) {
        return refused();
    }
    failure(s)
}

/// SL-CRY-D013, `wipe`.
pub fn wipe<P: Provider>(pr: &P, s: &mut State) {
    pr.wipe(&mut s.kdata);
    pr.wipe(&mut s.kack);
    s.wiped = true;
}
