//! Shared types of the PQ-TFTP C API (`pqt_common.h`).
//!
//! Every fallible call returns [`Result`]: `Ok` is `PQT_OK`, and `Err` carries
//! the `pqt_status` the C function would return.  Every entry point checks its
//! preconditions before it changes anything, so an `Err` leaves the instance
//! as it was, as the headers' "no actions and no change" contracts require.

use std::fmt;

/// 2^32, the modulus of every clock and sequence number.
pub const U32: u64 = 1 << 32;

/// A non-OK `pqt_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqtError {
    InvalidArgument,
    Capacity,
    State,
    Unsupported,
    Crypto,
    Internal,
}

impl PqtError {
    /// The numeric `pqt_status`.
    pub fn status(self) -> i32 {
        match self {
            PqtError::InvalidArgument => 1,
            PqtError::Capacity => 2,
            PqtError::State => 3,
            PqtError::Unsupported => 4,
            PqtError::Crypto => 5,
            PqtError::Internal => 6,
        }
    }

    /// The status's name without its `PQT_` prefix, as traces write it.
    pub fn name(self) -> &'static str {
        match self {
            PqtError::InvalidArgument => "E_INVALID_ARGUMENT",
            PqtError::Capacity => "E_CAPACITY",
            PqtError::State => "E_STATE",
            PqtError::Unsupported => "E_UNSUPPORTED",
            PqtError::Crypto => "E_CRYPTO",
            PqtError::Internal => "E_INTERNAL",
        }
    }
}

impl fmt::Display for PqtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl std::error::Error for PqtError {}

pub type Result<T> = std::result::Result<T, PqtError>;

/// `Ok(())` when `cond` holds, else `Err(e)`.
pub fn require(cond: bool, e: PqtError) -> Result<()> {
    if cond { Ok(()) } else { Err(e) }
}

/// Terminal outcomes of a transfer or handshake (PQT-REQ-212).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Outcome {
    Completed = 1,
    Aborted = 2,
    Abandoned = 3,
}

impl Outcome {
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Completed => "COMPLETED",
            Outcome::Aborted => "ABORTED",
            Outcome::Abandoned => "ABANDONED",
        }
    }

    pub fn from_name(s: &str) -> Option<Outcome> {
        [Outcome::Completed, Outcome::Aborted, Outcome::Abandoned]
            .into_iter()
            .find(|o| o.name() == s)
    }
}

/// A transport endpoint.  Parts compare endpoints and copy them; they never
/// interpret the address (PQT-REQ-902).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub addr: String,
    pub port: u16,
}

impl Endpoint {
    pub fn new(addr: &str, port: u16) -> Endpoint {
        Endpoint { addr: addr.to_string(), port }
    }

    /// Parse `address:port`.
    pub fn parse(s: &str) -> Option<Endpoint> {
        let (a, p) = s.rsplit_once(':')?;
        Some(Endpoint::new(a, p.parse().ok()?))
    }

    pub fn same_address(&self, other: &Endpoint) -> bool {
        self.addr == other.addr
    }
}

// --- Build parameters (04-product-line.md) ---------------------------------

pub const FEATURE_BLKSIZE: u32 = 1 << 0;
pub const FEATURE_TSIZE: u32 = 1 << 1;
pub const FEATURE_TIMEOUT: u32 = 1 << 2;
pub const FEATURE_PQ: u32 = 1 << 3;
pub const FEATURE_PQ_REQUIRED: u32 = 1 << 4;
pub const FEATURE_WRITE: u32 = 1 << 5;
pub const FEATURE_UPDATE_AGENT: u32 = 1 << 6;
pub const FEATURE_REFUSE_WHEN_FULL: u32 = 1 << 7;

pub const FEATURE_NAMES: [(&str, u32); 8] = [
    ("BLKSIZE", FEATURE_BLKSIZE),
    ("TSIZE", FEATURE_TSIZE),
    ("TIMEOUT", FEATURE_TIMEOUT),
    ("PQ", FEATURE_PQ),
    ("PQ_REQUIRED", FEATURE_PQ_REQUIRED),
    ("WRITE", FEATURE_WRITE),
    ("UPDATE_AGENT", FEATURE_UPDATE_AGENT),
    ("REFUSE_WHEN_FULL", FEATURE_REFUSE_WHEN_FULL),
];

pub const API_VERSION: u32 = 1 << 8; // 0.1.0

/// `pqt_build_params`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildParams {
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
}

impl BuildParams {
    /// The reference values of PQT-PAR-01..08, with the given features.
    pub const fn reference(features: u32) -> BuildParams {
        BuildParams {
            api_version: API_VERSION,
            features,
            blksize_max: 1428,
            max_options: 16,
            tsize_max: 67_108_864,
            timeout_min_s: 1,
            timeout_max_s: 60,
            retransmit_max: 5,
            auth_failure_max: 8,
            session_table_max: 64,
        }
    }

    /// Every field zero, as a trace's omitted fields are.
    pub const fn zeroed() -> BuildParams {
        BuildParams {
            api_version: 0,
            features: 0,
            blksize_max: 0,
            max_options: 0,
            tsize_max: 0,
            timeout_min_s: 0,
            timeout_max_s: 0,
            retransmit_max: 0,
            auth_failure_max: 0,
            session_table_max: 0,
        }
    }

    pub fn has(&self, bit: u32) -> bool {
        self.features & bit != 0
    }
}

impl Default for BuildParams {
    fn default() -> Self {
        BuildParams::reference(0)
    }
}

/// The profiles of 04-product-line.md.
pub const PROFILE_BASE_DEVICE: BuildParams = BuildParams::reference(0x03);
pub const PROFILE_PQ_DEVICE: BuildParams = BuildParams::reference(0x5B);
pub const PROFILE_BASE_SERVER: BuildParams = BuildParams::reference(0x03);
pub const PROFILE_PQ_SERVER: BuildParams = BuildParams::reference(0x0B);

/// `pqt_component_info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComponentInfo {
    pub part: &'static str,
    pub name: &'static str,
    pub implementation: &'static str,
    pub params: BuildParams,
}

pub const IMPLEMENTATION: &str = "Rust port of the Python reference model (work/sys/jakebeal-rust)";

pub fn clamp(x: u64, lo: u64, hi: u64) -> u64 {
    x.max(lo).min(hi)
}
