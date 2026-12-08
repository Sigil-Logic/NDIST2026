"""Shared types of the PQ-TFTP C API (pqt_common.h), as a Python model.

Every fallible call either returns normally (PQT_OK) or raises PqtError
carrying the pqt_status it would return.  Every entry point validates before
it mutates, so a raised error leaves the instance as it was, as the C API's
"no actions and no change" contracts require.
"""

from dataclasses import dataclass, field
from typing import Tuple

U32 = 1 << 32

# --- Status codes -------------------------------------------------------

OK = 0
E_INVALID_ARGUMENT = 1
E_CAPACITY = 2
E_STATE = 3
E_UNSUPPORTED = 4
E_CRYPTO = 5
E_INTERNAL = 6

STATUS_NAMES = {
    OK: "OK", E_INVALID_ARGUMENT: "E_INVALID_ARGUMENT", E_CAPACITY: "E_CAPACITY",
    E_STATE: "E_STATE", E_UNSUPPORTED: "E_UNSUPPORTED", E_CRYPTO: "E_CRYPTO",
    E_INTERNAL: "E_INTERNAL",
}


class PqtError(Exception):
    """A non-OK pqt_status."""

    def __init__(self, status: int, why: str = ""):
        super().__init__(f"{STATUS_NAMES.get(status, status)}: {why}")
        self.status = status
        self.why = why


def require(cond: bool, status: int = E_INVALID_ARGUMENT, why: str = "") -> None:
    if not cond:
        raise PqtError(status, why)


# --- Outcomes (PQT-REQ-212) ---------------------------------------------

COMPLETED = 1
ABORTED = 2
ABANDONED = 3
OUTCOME_NAMES = {COMPLETED: "COMPLETED", ABORTED: "ABORTED", ABANDONED: "ABANDONED"}

# --- Endpoints ----------------------------------------------------------

# An endpoint is (address, port).  Parts compare endpoints and copy them;
# they never interpret the address (PQT-REQ-902).
Endpoint = Tuple[str, int]


def same_address(a: Endpoint, b: Endpoint) -> bool:
    return a[0] == b[0]


# --- Build parameters (04-product-line.md) ------------------------------

FEATURE_BLKSIZE = 1 << 0
FEATURE_TSIZE = 1 << 1
FEATURE_TIMEOUT = 1 << 2
FEATURE_PQ = 1 << 3
FEATURE_PQ_REQUIRED = 1 << 4
FEATURE_WRITE = 1 << 5
FEATURE_UPDATE_AGENT = 1 << 6
FEATURE_REFUSE_WHEN_FULL = 1 << 7

FEATURE_BITS = {
    "BLKSIZE": FEATURE_BLKSIZE, "TSIZE": FEATURE_TSIZE, "TIMEOUT": FEATURE_TIMEOUT,
    "PQ": FEATURE_PQ, "PQ_REQUIRED": FEATURE_PQ_REQUIRED, "WRITE": FEATURE_WRITE,
    "UPDATE_AGENT": FEATURE_UPDATE_AGENT, "REFUSE_WHEN_FULL": FEATURE_REFUSE_WHEN_FULL,
}

API_VERSION = (0 << 16) | (1 << 8) | 0


@dataclass
class BuildParams:
    """pqt_build_params.  Defaults are the reference values of PQT-PAR-01..08."""
    features: int = 0
    blksize_max: int = 1428
    max_options: int = 16
    tsize_max: int = 67108864
    timeout_min_s: int = 1
    timeout_max_s: int = 60
    retransmit_max: int = 5
    auth_failure_max: int = 8
    session_table_max: int = 64
    api_version: int = API_VERSION

    def has(self, bit: int) -> bool:
        return bool(self.features & bit)


# The profiles of 04-product-line.md, by their features words.
PROFILE_BASE_DEVICE = BuildParams(features=0x03)
PROFILE_PQ_DEVICE = BuildParams(features=0x5B)
PROFILE_BASE_SERVER = BuildParams(features=0x03)
PROFILE_PQ_SERVER = BuildParams(features=0x0B)


@dataclass(frozen=True)
class ComponentInfo:
    part: str
    name: str
    implementation: str
    params: BuildParams = field(default_factory=BuildParams)


IMPLEMENTATION = "Python reference model (work/sys/jakebeal-python)"


def clamp(x: int, lo: int, hi: int) -> int:
    return lo if x < lo else hi if x > hi else x
