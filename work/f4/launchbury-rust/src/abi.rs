//! The C API's records and constants that F4 uses, declared by hand with C layout
//! (07-c-api.md §1: `#[repr(C)]` structs; enumerations as fixed-width integers, never Rust
//! `enum`).  Each item names the header it comes from.

use core::ffi::{c_char, c_void};

// ------------------------------------------------------------------ pqt_common.h

pub type PqtStatus = i32;
pub const PQT_OK: PqtStatus = 0;
pub const PQT_E_INVALID_ARGUMENT: PqtStatus = 1;
pub const PQT_E_CAPACITY: PqtStatus = 2;
pub const PQT_E_STATE: PqtStatus = 3;
pub const PQT_E_CRYPTO: PqtStatus = 5;

pub type PqtFlag = u8;

pub const PQT_STATE_ALIGN: usize = 16;

#[allow(clippy::identity_op)] // written as the header writes it: major << 16 | minor << 8 | patch
pub const PQT_API_VERSION: u32 = (0 << 16) | (1 << 8) | 0;
pub const PQT_FEATURE_PQ: u32 = 1 << 3;

/// A read-only, borrowed byte span.  `ptr` may be null only when `len` is 0.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqtBytes {
    pub ptr: *const u8,
    pub len: usize,
}

impl PqtBytes {
    pub const EMPTY: PqtBytes = PqtBytes { ptr: core::ptr::null(), len: 0 };
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PqtBuildParams {
    pub api_version: u32,
    pub features: u32,
    pub blksize_max: u16,
    pub max_options: u16,
    pub tsize_max: u32,
    pub timeout_min_s: u8,
    pub timeout_max_s: u8,
    pub retransmit_max: u8,
    pub auth_failure_max: u8,
    pub session_table_max: u16,
    pub reserved: u16,
}

#[repr(C)]
#[derive(Debug)]
pub struct PqtComponentInfo {
    pub part: *const c_char,
    pub name: *const c_char,
    pub implementation: *const c_char,
    pub params: PqtBuildParams,
}

// ------------------------------------------------------------------ pqt_codec.h

pub type PqtOpcode = u16;
pub const PQT_OP_RRQ: PqtOpcode = 1;
pub const PQT_OP_WRQ: PqtOpcode = 2;
pub const PQT_OP_DATA: PqtOpcode = 3;
pub const PQT_OP_ACK: PqtOpcode = 4;
pub const PQT_OP_ERROR: PqtOpcode = 5;
pub const PQT_OP_OACK: PqtOpcode = 6;
pub const PQT_OP_ADATA: PqtOpcode = 0x4144;
pub const PQT_OP_AACK: PqtOpcode = 0x4141;

pub const PQT_OPTIONS_CAP: usize = 16;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqtOption {
    pub name: PqtBytes,
    pub value: PqtBytes,
}

impl PqtOption {
    pub const EMPTY: PqtOption = PqtOption { name: PqtBytes::EMPTY, value: PqtBytes::EMPTY };
}

/// A packet: a flat record whose fields not named for its opcode are zero.  Equality compares
/// spans by pointer and length, which is the header's "VIEW" relation: equal spans are the same
/// octets in the same storage.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqtPacket {
    pub opcode: PqtOpcode,
    pub filename: PqtBytes,
    pub mode: PqtBytes,
    pub option_count: u16,
    pub options: [PqtOption; PQT_OPTIONS_CAP],
    pub block: u16,
    pub payload: PqtBytes,
    pub tag: PqtBytes,
    pub error_code: u16,
    pub error_message: PqtBytes,
    pub hs_version: u8,
    pub hs_suite: u8,
    pub hs_nonce: PqtBytes,
    pub kem_ciphertext: PqtBytes,
    pub session_id: PqtBytes,
}

impl PqtPacket {
    /// The all-zero packet: what a call that delivers nothing leaves in its output.
    pub const ZERO: PqtPacket = PqtPacket {
        opcode: 0,
        filename: PqtBytes::EMPTY,
        mode: PqtBytes::EMPTY,
        option_count: 0,
        options: [PqtOption::EMPTY; PQT_OPTIONS_CAP],
        block: 0,
        payload: PqtBytes::EMPTY,
        tag: PqtBytes::EMPTY,
        error_code: 0,
        error_message: PqtBytes::EMPTY,
        hs_version: 0,
        hs_suite: 0,
        hs_nonce: PqtBytes::EMPTY,
        kem_ciphertext: PqtBytes::EMPTY,
        session_id: PqtBytes::EMPTY,
    };
}

// ------------------------------------------------------------------ pqt_crypto.h

pub const PQT_KEY_LEN: usize = 32;
pub const PQT_TAG_LEN: usize = 32;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PqtParts {
    pub part: *const PqtBytes,
    pub count: usize,
}

#[repr(C)]
pub struct PqtHashState {
    pub opaque: [u64; 32],
}

/// The crypto provider: a table of function pointers (null allowed for operations a part does
/// not use).  F4 uses `mac`, `mac_verify`, and `wipe`.
#[repr(C)]
pub struct PqtCryptoOps {
    pub ctx: *mut c_void,
    pub kem_encaps: Option<unsafe extern "C" fn(*mut c_void, *const u8, *const u8, *mut u8, *mut u8) -> PqtStatus>,
    pub kem_decaps: Option<unsafe extern "C" fn(*mut c_void, *const u8, *mut u8) -> PqtStatus>,
    pub hash: Option<unsafe extern "C" fn(*mut c_void, PqtParts, *mut u8) -> PqtStatus>,
    pub hash_init: Option<unsafe extern "C" fn(*mut c_void, *mut PqtHashState) -> PqtStatus>,
    pub hash_update: Option<unsafe extern "C" fn(*mut c_void, *mut PqtHashState, PqtBytes) -> PqtStatus>,
    pub hash_final: Option<unsafe extern "C" fn(*mut c_void, *mut PqtHashState, *mut u8) -> PqtStatus>,
    pub kdf: Option<unsafe extern "C" fn(*mut c_void, *const u8, PqtBytes, PqtParts, *mut u8) -> PqtStatus>,
    pub mac: Option<unsafe extern "C" fn(*mut c_void, *const u8, PqtParts, *mut u8) -> PqtStatus>,
    pub mac_verify:
        Option<unsafe extern "C" fn(*mut c_void, *const u8, PqtParts, *const u8, *mut PqtFlag) -> PqtStatus>,
    pub sig_verify:
        Option<unsafe extern "C" fn(*mut c_void, *const u8, PqtParts, *const u8, *mut PqtFlag) -> PqtStatus>,
    pub wipe: Option<unsafe extern "C" fn(*mut c_void, *mut c_void, usize)>,
}

// ------------------------------------------------------------------ pqt_handshake.h

/// Keys for one transfer (PQT-REQ-308).  Secret.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PqtXferKeys {
    pub data_key: [u8; PQT_KEY_LEN],
    pub ack_key: [u8; PQT_KEY_LEN],
}

// ------------------------------------------------------------------ pqt_integrity.h

pub type PqtIntegVerdict = u8;
/// Not a verdict: what a refused call leaves in `*verdict` (the model's V_NONE).
pub const PQT_INTEG_NONE: PqtIntegVerdict = 0;
pub const PQT_INTEG_PASS: PqtIntegVerdict = 1;
pub const PQT_INTEG_DROP: PqtIntegVerdict = 2;
pub const PQT_INTEG_ABORT: PqtIntegVerdict = 3;
