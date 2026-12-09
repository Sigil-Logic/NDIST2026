//! F2: the packet and option codec (`pqt_codec.h`; 06-design.md D-F2-1..4).
//!
//! Decoding is total and syntactic: every octet string gets a packet or the
//! first failure met reading it from the front (D-F2-3).  Encoding refuses
//! every packet whose encoding would not decode back to itself under the most
//! permissive limits (D-F2-4).  Every slice access is bounds-checked, so a
//! read outside the datagram is impossible rather than silent (PQT-SC-102.2).

use crate::common::{ComponentInfo, IMPLEMENTATION, PqtError, Result};
use crate::crypto::{HS_NONCE_LEN, KEM_CT_LEN, SID_LEN, TAG_LEN};

pub const RRQ: u16 = 1;
pub const WRQ: u16 = 2;
pub const DATA: u16 = 3;
pub const ACK: u16 = 4;
pub const ERROR: u16 = 5;
pub const OACK: u16 = 6;
pub const KEMINIT: u16 = 0x4B49;
pub const KEMREPLY: u16 = 0x4B52;
pub const ADATA: u16 = 0x4144;
pub const AACK: u16 = 0x4141;

const OP_NAMES: [(u16, &str); 10] = [
    (RRQ, "RRQ"),
    (WRQ, "WRQ"),
    (DATA, "DATA"),
    (ACK, "ACK"),
    (ERROR, "ERROR"),
    (OACK, "OACK"),
    (KEMINIT, "KEMINIT"),
    (KEMREPLY, "KEMREPLY"),
    (ADATA, "ADATA"),
    (AACK, "AACK"),
];

pub fn op_name(op: u16) -> Option<&'static str> {
    OP_NAMES.iter().find(|(o, _)| *o == op).map(|(_, n)| *n)
}

pub fn op_by_name(name: &str) -> Option<u16> {
    OP_NAMES.iter().find(|(_, n)| *n == name).map(|(o, _)| *o)
}

fn is_base(op: u16) -> bool {
    (RRQ..=OACK).contains(&op)
}

fn is_pq(op: u16) -> bool {
    matches!(op, KEMINIT | KEMREPLY | ADATA | AACK)
}

pub const DEFAULT_BLKSIZE: u16 = 512;
pub const BLKSIZE_MIN: u16 = 8;
pub const BLKSIZE_RFC_MAX: u16 = 65464;
pub const REQUEST_MAX_LEN: usize = 512;
pub const OPTIONS_CAP: usize = 16;
pub const HS_VERSION: u8 = 1;
pub const SUITE_V1: u8 = 1;
pub const KEMINIT_LEN: usize = 4 + HS_NONCE_LEN + KEM_CT_LEN; // 1124
pub const KEMREPLY_LEN: usize = 4 + SID_LEN + TAG_LEN; // 44
pub const AACK_LEN: usize = 4 + TAG_LEN; // 36

/// One option as it appears on the wire, without its terminating zeros.
pub type Opt = (Vec<u8>, Vec<u8>);

/// `pqt_packet`: a flat record; only the fields of the opcode are meaningful.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Packet {
    pub opcode: u16,
    pub filename: Vec<u8>,
    pub mode: Vec<u8>,
    pub options: Vec<Opt>,
    pub block: u16,
    pub payload: Vec<u8>,
    /// ADATA and AACK tag; KEMREPLY confirm.
    pub tag: Vec<u8>,
    pub error_code: u16,
    pub error_message: Vec<u8>,
    pub hs_version: u8,
    pub hs_suite: u8,
    pub hs_nonce: Vec<u8>,
    pub kem_ciphertext: Vec<u8>,
    pub session_id: Vec<u8>,
}

impl Packet {
    pub fn new(opcode: u16) -> Packet {
        Packet { opcode, ..Default::default() }
    }

    pub fn ack(block: u16) -> Packet {
        Packet { opcode: ACK, block, ..Default::default() }
    }

    pub fn data(block: u16, payload: Vec<u8>) -> Packet {
        Packet { opcode: DATA, block, payload, ..Default::default() }
    }

    pub fn error(code: u16, message: &str) -> Packet {
        Packet {
            opcode: ERROR,
            error_code: code,
            error_message: message.as_bytes().to_vec(),
            ..Default::default()
        }
    }

    pub fn request(opcode: u16, filename: &str, mode: &str, options: &[(&str, &str)]) -> Packet {
        Packet {
            opcode,
            filename: filename.as_bytes().to_vec(),
            mode: mode.as_bytes().to_vec(),
            options: options
                .iter()
                .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
                .collect(),
            ..Default::default()
        }
    }
}

/// `lower(x)`: ASCII A..Z mapped to a..z.
pub fn lower(b: &[u8]) -> Vec<u8> {
    b.to_ascii_lowercase()
}

/// `pqt_option_find`: the index of the option named `name`, ignoring ASCII
/// case, or None when absent.
pub fn option_find(pkt: &Packet, name: &[u8]) -> Option<usize> {
    pkt.options.iter().position(|(k, _)| k.eq_ignore_ascii_case(name))
}

pub fn option_value<'a>(pkt: &'a Packet, name: &[u8]) -> Option<&'a [u8]> {
    option_find(pkt, name).map(|i| pkt.options[i].1.as_slice())
}

/// `pqt_codec_limits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_payload: u16,
    pub max_options: u16,
    pub pq_enabled: bool,
}

pub const PERMISSIVE: Limits = Limits {
    max_payload: BLKSIZE_RFC_MAX,
    max_options: OPTIONS_CAP as u16,
    pq_enabled: true,
};

/// Why a datagram failed to decode, in `pqt_codec.h`'s numbering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum DecodeError {
    Empty = 1,
    ShortHeader = 2,
    UnknownOpcode = 3,
    RequestTooLong = 4,
    UnterminatedFilename = 5,
    EmptyFilename = 6,
    UnterminatedMode = 7,
    IncompleteOption = 8,
    EmptyOptionName = 9,
    DuplicateOption = 10,
    TooManyOptions = 11,
    PayloadTooLong = 12,
    BadLength = 13,
    UnterminatedMessage = 14,
    TrailingBytes = 15,
    BadHsVersion = 16,
    EmptyOack = 17,
}

/// Index 0 is `OK`; index n is the failure numbered n.
pub const DEC_NAMES: [&str; 18] = [
    "OK",
    "EMPTY",
    "SHORT_HEADER",
    "UNKNOWN_OPCODE",
    "REQUEST_TOO_LONG",
    "UNTERMINATED_FILENAME",
    "EMPTY_FILENAME",
    "UNTERMINATED_MODE",
    "INCOMPLETE_OPTION",
    "EMPTY_OPTION_NAME",
    "DUPLICATE_OPTION",
    "TOO_MANY_OPTIONS",
    "PAYLOAD_TOO_LONG",
    "BAD_LENGTH",
    "UNTERMINATED_MESSAGE",
    "TRAILING_BYTES",
    "BAD_HS_VERSION",
    "EMPTY_OACK",
];

const DEC_ALL: [DecodeError; 17] = {
    use DecodeError::*;
    [
        Empty,
        ShortHeader,
        UnknownOpcode,
        RequestTooLong,
        UnterminatedFilename,
        EmptyFilename,
        UnterminatedMode,
        IncompleteOption,
        EmptyOptionName,
        DuplicateOption,
        TooManyOptions,
        PayloadTooLong,
        BadLength,
        UnterminatedMessage,
        TrailingBytes,
        BadHsVersion,
        EmptyOack,
    ]
};

impl DecodeError {
    pub fn name(self) -> &'static str {
        DEC_NAMES[self as usize]
    }

    pub fn from_name(s: &str) -> Option<DecodeError> {
        DEC_ALL.into_iter().find(|e| e.name() == s)
    }
}

/// The position of the first zero at or after `from`.
fn find0(d: &[u8], from: usize) -> Option<usize> {
    d.get(from..)?.iter().position(|&c| c == 0).map(|i| i + from)
}

fn be16(d: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([d[at], d[at + 1]])
}

/// The option list, pair by pair to the end of the datagram (D-F2-3).
fn options(d: &[u8], mut pos: usize, max_options: u16) -> std::result::Result<Vec<Opt>, DecodeError> {
    let mut opts: Vec<Opt> = Vec::new();
    while pos < d.len() {
        if opts.len() == max_options as usize {
            return Err(DecodeError::TooManyOptions);
        }
        let z = find0(d, pos).ok_or(DecodeError::IncompleteOption)?;
        let name = &d[pos..z];
        if name.is_empty() {
            return Err(DecodeError::EmptyOptionName);
        }
        if opts.iter().any(|(k, _)| k.eq_ignore_ascii_case(name)) {
            return Err(DecodeError::DuplicateOption);
        }
        pos = z + 1;
        let z2 = find0(d, pos).ok_or(DecodeError::IncompleteOption)?;
        opts.push((name.to_vec(), d[pos..z2].to_vec()));
        pos = z2 + 1;
    }
    Ok(opts)
}

/// `pqt_decode`: the packet, or the first failure in reading order.
pub fn decode(d: &[u8], lim: &Limits) -> std::result::Result<Packet, DecodeError> {
    use DecodeError::*;
    let n = d.len();
    match n {
        0 => return Err(Empty),
        1 => return Err(ShortHeader),
        _ => {}
    }
    let op = be16(d, 0);
    if !(is_base(op) || (lim.pq_enabled && is_pq(op))) {
        return Err(UnknownOpcode);
    }
    let mut p = Packet::new(op);
    if op == RRQ || op == WRQ {
        if n > REQUEST_MAX_LEN {
            return Err(RequestTooLong);
        }
        let z = find0(d, 2).ok_or(UnterminatedFilename)?;
        if z == 2 {
            return Err(EmptyFilename);
        }
        let z2 = find0(d, z + 1).ok_or(UnterminatedMode)?;
        p.filename = d[2..z].to_vec();
        p.mode = d[z + 1..z2].to_vec();
        p.options = options(d, z2 + 1, lim.max_options)?;
        return Ok(p);
    }
    if op == OACK {
        if n == 2 {
            return Err(EmptyOack);
        }
        p.options = options(d, 2, lim.max_options)?;
        return Ok(p);
    }
    if n < 4 {
        return Err(ShortHeader);
    }
    let block = be16(d, 2);
    match op {
        DATA => {
            if n - 4 > lim.max_payload as usize {
                return Err(PayloadTooLong);
            }
            p.block = block;
            p.payload = d[4..].to_vec();
        }
        ACK => {
            if n > 4 {
                return Err(BadLength);
            }
            p.block = block;
        }
        ERROR => {
            let z = find0(d, 4).ok_or(UnterminatedMessage)?;
            if z != n - 1 {
                return Err(TrailingBytes);
            }
            p.error_code = block;
            p.error_message = d[4..z].to_vec();
        }
        KEMINIT | KEMREPLY => {
            if d[2] != HS_VERSION || d[3] != SUITE_V1 {
                return Err(BadHsVersion);
            }
            if n != if op == KEMINIT { KEMINIT_LEN } else { KEMREPLY_LEN } {
                return Err(BadLength);
            }
            p.hs_version = d[2];
            p.hs_suite = d[3];
            if op == KEMINIT {
                p.hs_nonce = d[4..4 + HS_NONCE_LEN].to_vec();
                p.kem_ciphertext = d[4 + HS_NONCE_LEN..].to_vec();
            } else {
                p.session_id = d[4..4 + SID_LEN].to_vec();
                p.tag = d[4 + SID_LEN..].to_vec();
            }
        }
        ADATA => {
            if n < AACK_LEN {
                return Err(BadLength);
            }
            if n - AACK_LEN > lim.max_payload as usize {
                return Err(PayloadTooLong);
            }
            p.block = block;
            p.payload = d[4..n - TAG_LEN].to_vec();
            p.tag = d[n - TAG_LEN..].to_vec();
        }
        _ => {
            // AACK
            if n != AACK_LEN {
                return Err(BadLength);
            }
            p.block = block;
            p.tag = d[4..].to_vec();
        }
    }
    Ok(p)
}

fn no_zero(b: &[u8]) -> bool {
    !b.contains(&0)
}

fn options_ok(opts: &[Opt]) -> bool {
    if opts.len() > OPTIONS_CAP {
        return false;
    }
    for (i, (k, v)) in opts.iter().enumerate() {
        if k.is_empty() || !no_zero(k) || !no_zero(v) {
            return false;
        }
        if opts[..i].iter().any(|(k2, _)| k2.eq_ignore_ascii_case(k)) {
            return false;
        }
    }
    true
}

fn push_options(out: &mut Vec<u8>, opts: &[Opt]) {
    for (k, v) in opts {
        out.extend_from_slice(k);
        out.push(0);
        out.extend_from_slice(v);
        out.push(0);
    }
}

/// `pqt_encode`.  `Err(InvalidArgument)` for every packet that would not
/// decode back to itself under the most permissive limits (D-F2-4).
pub fn encode(p: &Packet) -> Result<Vec<u8>> {
    let bad = Err(PqtError::InvalidArgument);
    let mut out = p.opcode.to_be_bytes().to_vec();
    match p.opcode {
        RRQ | WRQ => {
            if p.filename.is_empty() || !no_zero(&p.filename) || !no_zero(&p.mode) {
                return bad;
            }
            if !options_ok(&p.options) {
                return bad;
            }
            out.extend_from_slice(&p.filename);
            out.push(0);
            out.extend_from_slice(&p.mode);
            out.push(0);
            push_options(&mut out, &p.options);
            if out.len() > REQUEST_MAX_LEN {
                return bad;
            }
        }
        DATA | ADATA | ACK | AACK => {
            let has_payload = matches!(p.opcode, DATA | ADATA);
            let has_tag = matches!(p.opcode, ADATA | AACK);
            if has_payload && p.payload.len() > BLKSIZE_RFC_MAX as usize {
                return bad;
            }
            if has_tag && p.tag.len() != TAG_LEN {
                return bad;
            }
            out.extend_from_slice(&p.block.to_be_bytes());
            if has_payload {
                out.extend_from_slice(&p.payload);
            }
            if has_tag {
                out.extend_from_slice(&p.tag);
            }
        }
        ERROR => {
            if p.error_code > 8 || !no_zero(&p.error_message) {
                return bad;
            }
            out.extend_from_slice(&p.error_code.to_be_bytes());
            out.extend_from_slice(&p.error_message);
            out.push(0);
        }
        OACK => {
            if p.options.is_empty() || !options_ok(&p.options) {
                return bad;
            }
            push_options(&mut out, &p.options);
        }
        KEMINIT | KEMREPLY => {
            if p.hs_version != HS_VERSION || p.hs_suite != SUITE_V1 {
                return bad;
            }
            out.push(p.hs_version);
            out.push(p.hs_suite);
            if p.opcode == KEMINIT {
                if p.hs_nonce.len() != HS_NONCE_LEN || p.kem_ciphertext.len() != KEM_CT_LEN {
                    return bad;
                }
                out.extend_from_slice(&p.hs_nonce);
                out.extend_from_slice(&p.kem_ciphertext);
            } else {
                if p.session_id.len() != SID_LEN || p.tag.len() != TAG_LEN {
                    return bad;
                }
                out.extend_from_slice(&p.session_id);
                out.extend_from_slice(&p.tag);
            }
        }
        _ => return bad,
    }
    Ok(out)
}

pub fn info() -> ComponentInfo {
    ComponentInfo {
        part: "F2",
        name: "pqt-codec",
        implementation: IMPLEMENTATION,
        params: crate::common::BuildParams::reference(0),
    }
}
