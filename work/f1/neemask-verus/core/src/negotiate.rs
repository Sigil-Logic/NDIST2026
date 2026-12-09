//! F1: the request decision (D-F1-4), option values and the OACK (D-F1-7),
//! and the initiator's domain and OACK check (D-F1-6).
//!
//! PQT-REQ-214, PQT-REQ-231 .. PQT-REQ-237, PQT-REQ-309, PQT-REQ-310.

use vstd::prelude::*;
use crate::codec::*;

verus! {

// ---------------------------------------------------------------------------
// Build parameters, roles, configuration (pqt_common.h, pqt_transfer.h)
// ---------------------------------------------------------------------------

pub const F_BLKSIZE: u32 = 1;
pub const F_TSIZE: u32 = 2;
pub const F_TIMEOUT: u32 = 4;
pub const F_PQ: u32 = 8;
pub const F_PQ_REQUIRED: u32 = 16;
pub const F_WRITE: u32 = 32;
pub const F_UPDATE_AGENT: u32 = 64;
pub const F_REFUSE_WHEN_FULL: u32 = 128;

pub const ACC_BLKSIZE: u8 = 1;
pub const ACC_TIMEOUT: u8 = 2;
pub const ACC_TSIZE: u8 = 4;
pub const ACC_PQ: u8 = 8;

pub const DEFAULT_BLKSIZE: u16 = 512;
pub const BLKSIZE_MIN: u16 = 8;

/// pqt_build_params: the constants of one build (04-product-line.md).
#[derive(Clone, Copy, Debug)]
pub struct Build {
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

impl Build {
    pub fn has(&self, f: u32) -> bool {
        self.features & f != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Read,
    Write,
}

/// pqt_xfer_config.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub role: Role,
    pub direction: Direction,
    pub pq_required: bool,
    pub retransmit_max: u8,
    pub blksize_max: u16,
    pub tsize_max: u32,
    pub rto_initial_ms: u32,
    pub rto_min_ms: u32,
    pub rto_max_ms: u32,
    pub dally_ms: u32,
}

/// pqt_agreed: what one transfer runs under.
#[derive(Clone, Copy, Debug)]
pub struct Agreed {
    pub blksize: u16,
    pub timeout_s: u8,
    pub tsize_known: bool,
    pub tsize: u32,
    pub pq: bool,
    pub accepted: u8,
    pub session_id: [u8; 8],
    pub xfer_nonce: [u8; 16],
}

/// blksize 512, no timeout, no tsize, no PQ, nothing accepted (D-F1-1).
pub fn defaults() -> (r: Agreed)
    ensures
        r.blksize == DEFAULT_BLKSIZE,
        r.timeout_s == 0,
        !r.tsize_known,
        !r.pq,
        r.accepted == 0,
{
    Agreed {
        blksize: DEFAULT_BLKSIZE,
        timeout_s: 0,
        tsize_known: false,
        tsize: 0,
        pq: false,
        accepted: 0,
        session_id: [0u8;8],
        xfer_nonce: [0u8;16],
    }
}

/// pqt_request_facts.
#[derive(Clone, Copy, Debug)]
pub struct Facts {
    pub file_exists: bool,
    pub file_permitted: bool,
    pub resource_protected: bool,
    pub session_valid: bool,
    pub file_size: u32,
    pub space_available: u32,
}

/// pqt_request_decision.
#[derive(Clone, Copy, Debug)]
pub enum Decision {
    Proceed { send_oack: bool, agreed: Agreed },
    Refuse { code: u16 },
}

// ---------------------------------------------------------------------------
// Decimals (D-F1-7): 1 to 10 ASCII digits whose value is below 2^32
// ---------------------------------------------------------------------------

pub open spec fn is_digit(b: u8) -> bool {
    48 <= b && b <= 57
}

pub open spec fn digits_val(s: Seq<u8>) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        digits_val(s.drop_last()) * 10 + (s.last() - 48) as nat
    }
}

pub open spec fn all_digits(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> is_digit(#[trigger] s[i])
}

pub open spec fn spec_decimal(s: Seq<u8>) -> Option<u32> {
    if 1 <= s.len() <= 10 && all_digits(s) && digits_val(s) < 0x1_0000_0000 {
        Some(digits_val(s) as u32)
    } else {
        None
    }
}

/// Written without a leading zero, as the OACK writes decimals.
pub open spec fn canonical(s: Seq<u8>) -> bool {
    s.len() == 1 || (s.len() > 1 && s[0] != 48)
}

proof fn lemma_digits_val_bound(s: Seq<u8>)
    requires
        all_digits(s),
    ensures
        digits_val(s) < pow10(s.len()),
    decreases s.len(),
{
    if s.len() > 0 {
        let t = s.drop_last();
        assert(all_digits(t)) by {
            assert forall|i: int| 0 <= i < t.len() implies is_digit(#[trigger] t[i]) by {
                assert(t[i] == s[i]);
            }
        }
        lemma_digits_val_bound(t);
        assert(is_digit(s[s.len() - 1]));
        assert(digits_val(t) * 10 + 9 < pow10(t.len()) * 10) by (nonlinear_arith)
            requires
                digits_val(t) < pow10(t.len()),
        ;
    }
}

pub open spec fn pow10(n: nat) -> nat
    decreases n,
{
    if n == 0 {
        1
    } else {
        10 * pow10((n - 1) as nat)
    }
}

pub fn parse_decimal(s: &[u8]) -> (r: Option<u32>)
    ensures
        r == spec_decimal(s@),
{
    if s.len() < 1 || s.len() > 10 {
        return None;
    }
    let mut v: u64 = 0;
    let mut i = 0;
    while i < s.len()
        invariant
            0 <= i <= s.len() <= 10,
            all_digits(s@.subrange(0, i as int)),
            v == digits_val(s@.subrange(0, i as int)),
            v < pow10(i as nat),
        decreases s.len() - i,
    {
        let b = s[i];
        if b < 48 || b > 57 {
            assert(!all_digits(s@));
            return None;
        }
        let ghost prev = s@.subrange(0, i as int);
        assert(s@.subrange(0, i + 1).drop_last() =~= prev);
        assert(pow10(10) == 10_000_000_000) by (compute);
        assert(pow10((i + 1) as nat) == 10 * pow10(i as nat));
        assert(pow10(i as nat) <= 1_000_000_000) by {
            lemma_pow10_mono(i as nat, 9);
            assert(pow10(9) == 1_000_000_000) by (compute);
        }
        v = v * 10 + (b - 48) as u64;
        i += 1;
        assert(all_digits(s@.subrange(0, i as int))) by {
            assert forall|k: int| 0 <= k < i implies is_digit(#[trigger] s@.subrange(0, i as int)[k]) by {
                if k < i - 1 {
                    assert(s@.subrange(0, i as int)[k] == prev[k]);
                }
            }
        }
    }
    assert(s@.subrange(0, s.len() as int) =~= s@);
    if v >= 0x1_0000_0000 {
        return None;
    }
    Some(v as u32)
}

proof fn lemma_pow10_mono(a: nat, b: nat)
    requires
        a <= b,
    ensures
        pow10(a) <= pow10(b),
    decreases b,
{
    if a < b {
        lemma_pow10_mono(a, (b - 1) as nat);
    }
}

/// The decimal digits of `v`, without a leading zero.
pub open spec fn spec_fmt(v: nat) -> Seq<u8>
    decreases v,
{
    if v < 10 {
        seq![(48 + v) as u8]
    } else {
        spec_fmt(v / 10).push((48 + v % 10) as u8)
    }
}

proof fn lemma_fmt(v: nat)
    ensures
        all_digits(spec_fmt(v)),
        digits_val(spec_fmt(v)) == v,
        spec_fmt(v).len() >= 1,
        v >= 1 ==> spec_fmt(v)[0] != 48,
        v < pow10(spec_fmt(v).len()),
        v >= 1 ==> v >= pow10((spec_fmt(v).len() - 1) as nat),
    decreases v,
{
    if v >= 10 {
        let t = spec_fmt(v / 10);
        lemma_fmt(v / 10);
        let s = spec_fmt(v);
        assert(s.drop_last() =~= t);
        assert(all_digits(s)) by {
            assert forall|i: int| 0 <= i < s.len() implies is_digit(#[trigger] s[i]) by {
                if i < t.len() {
                    assert(s[i] == t[i]);
                }
            }
        }
        assert(v == (v / 10) * 10 + v % 10);
        assert(s.last() == (48 + v % 10) as u8);
        assert((s.last() - 48) as nat == v % 10);
        assert(digits_val(s) == digits_val(t) * 10 + v % 10);
        assert(v < pow10(t.len()) * 10) by (nonlinear_arith)
            requires
                v / 10 < pow10(t.len()),
                v == (v / 10) * 10 + v % 10,
                v % 10 < 10,
        ;
        assert(v >= pow10((t.len() - 1) as nat) * 10) by (nonlinear_arith)
            requires
                v / 10 >= pow10((t.len() - 1) as nat),
                v == (v / 10) * 10 + v % 10,
                v % 10 >= 0,
        ;
        assert(s[0] == t[0]);
        assert(pow10(s.len()) == 10 * pow10(t.len()));
        assert(pow10((s.len() - 1) as nat) == pow10(t.len()));
        assert(t.len() >= 1);
        assert(pow10(t.len()) == 10 * pow10((t.len() - 1) as nat));
    } else {
        let s = spec_fmt(v);
        assert(s.drop_last() =~= Seq::<u8>::empty());
        assert(s.last() == (48 + v) as u8);
        assert(digits_val(s) == digits_val(s.drop_last()) * 10 + (s.last() - 48) as nat);
        assert(digits_val(Seq::<u8>::empty()) == 0);
        assert(pow10(1) == 10 * pow10(0));
    }
}

/// D-F1-7: an agreed value written as the OACK writes it.
pub proof fn lemma_fmt_decimal(v: u32)
    ensures
        spec_decimal(spec_fmt(v as nat)) == Some(v),
        canonical(spec_fmt(v as nat)),
{
    lemma_fmt(v as nat);
    let s = spec_fmt(v as nat);
    if s.len() > 10 && v >= 1 {
        lemma_pow10_mono(10, (s.len() - 1) as nat);
        assert(pow10(10) == 10_000_000_000) by (compute);
    }
}

fn push_decimal(out: &mut Vec<u8>, v: u32)
    ensures
        final(out)@ == old(out)@ + spec_fmt(v as nat),
    decreases v,
{
    if v >= 10 {
        push_decimal(out, v / 10);
    }
    out.push((48 + v % 10) as u8);
    proof {
        if v >= 10 {
            assert(final(out)@ =~= old(out)@ + spec_fmt(v as nat));
        } else {
            assert(final(out)@ =~= old(out)@ + spec_fmt(v as nat));
        }
    }
}

pub fn fmt_decimal(v: u32) -> (r: Vec<u8>)
    ensures
        r@ == spec_fmt(v as nat),
        spec_decimal(r@) == Some(v),
        canonical(r@),
{
    let mut out = Vec::new();
    push_decimal(&mut out, v);
    assert(out@ =~= spec_fmt(v as nat));
    proof {
        lemma_fmt_decimal(v);
    }
    out
}

fn is_canonical(s: &[u8]) -> (r: bool)
    ensures
        r == canonical(s@),
{
    s.len() == 1 || (s.len() > 1 && s[0] != 48)
}

// ---------------------------------------------------------------------------
// The PQ options' forms (D-F1-7): lowercase hex of a fixed length
// ---------------------------------------------------------------------------

pub open spec fn is_lower_hex(b: u8) -> bool {
    (48 <= b && b <= 57) || (97 <= b && b <= 102)
}

pub open spec fn hex_form(s: Seq<u8>, n: nat) -> bool {
    s.len() == 2 * n && forall|i: int| 0 <= i < s.len() ==> is_lower_hex(#[trigger] s[i])
}

fn hex_val(b: u8) -> (r: u8)
    requires
        is_lower_hex(b),
    ensures
        r < 16,
{
    if b <= 57 {
        b - 48
    } else {
        b - 87
    }
}

pub fn check_hex(s: &[u8], n: usize) -> (r: bool)
    requires
        n <= 32,
    ensures
        r == hex_form(s@, n as nat),
{
    if s.len() != 2 * n {
        return false;
    }
    let mut i = 0;
    while i < s.len()
        invariant
            0 <= i <= s.len(),
            forall|k: int| 0 <= k < i ==> is_lower_hex(#[trigger] s@[k]),
        decreases s.len() - i,
    {
        let b = s[i];
        if !((48 <= b && b <= 57) || (97 <= b && b <= 102)) {
            return false;
        }
        i += 1;
    }
    true
}

fn hex_to_sid(s: &[u8]) -> [u8; 8]
    requires
        hex_form(s@, 8),
{
    let mut out = [0u8;8];
    let mut i = 0;
    while i < 8
        invariant
            0 <= i <= 8,
            hex_form(s@, 8),
        decreases 8 - i,
    {
        out[i] = hex_val(s[2 * i]) * 16 + hex_val(s[2 * i + 1]);
        i += 1;
    }
    out
}

fn hex_to_nonce(s: &[u8]) -> [u8; 16]
    requires
        hex_form(s@, 16),
{
    let mut out = [0u8;16];
    let mut i = 0;
    while i < 16
        invariant
            0 <= i <= 16,
            hex_form(s@, 16),
        decreases 16 - i,
    {
        out[i] = hex_val(s[2 * i]) * 16 + hex_val(s[2 * i + 1]);
        i += 1;
    }
    out
}

fn hex_digit(v: u8) -> (r: u8)
    requires
        v < 16,
    ensures
        is_lower_hex(r),
{
    if v < 10 {
        48 + v
    } else {
        87 + v
    }
}

pub fn to_hex(b: &[u8]) -> (r: Vec<u8>)
    requires
        b.len() <= 32,
    ensures
        hex_form(r@, b.len() as nat),
{
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < b.len()
        invariant
            0 <= i <= b.len() <= 32,
            out@.len() == 2 * i,
            forall|k: int| 0 <= k < out@.len() ==> is_lower_hex(#[trigger] out@[k]),
        decreases b.len() - i,
    {
        out.push(hex_digit(b[i] / 16));
        out.push(hex_digit(b[i] % 16));
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Option names
// ---------------------------------------------------------------------------

pub fn name_blksize() -> (r: Vec<u8>) ensures r@ == seq![98u8, 108, 107, 115, 105, 122, 101] {
    let r = vec![98u8, 108, 107, 115, 105, 122, 101];
    assert(r@ =~= seq![98u8, 108, 107, 115, 105, 122, 101]);
    r
}

pub fn name_timeout() -> (r: Vec<u8>) ensures r@ == seq![116u8, 105, 109, 101, 111, 117, 116] {
    let r = vec![116u8, 105, 109, 101, 111, 117, 116];
    assert(r@ =~= seq![116u8, 105, 109, 101, 111, 117, 116]);
    r
}

pub fn name_tsize() -> (r: Vec<u8>) ensures r@ == seq![116u8, 115, 105, 122, 101] {
    let r = vec![116u8, 115, 105, 122, 101];
    assert(r@ =~= seq![116u8, 115, 105, 122, 101]);
    r
}

pub fn name_pqsid() -> (r: Vec<u8>) ensures r@ == seq![112u8, 113, 115, 105, 100] {
    let r = vec![112u8, 113, 115, 105, 100];
    assert(r@ =~= seq![112u8, 113, 115, 105, 100]);
    r
}

pub fn name_pqnonce() -> (r: Vec<u8>) ensures r@ == seq![112u8, 113, 110, 111, 110, 99, 101] {
    let r = vec![112u8, 113, 110, 111, 110, 99, 101];
    assert(r@ =~= seq![112u8, 113, 110, 111, 110, 99, 101]);
    r
}

pub fn is_octet(mode: &[u8]) -> bool {
    let octet: [u8; 5] = [111, 99, 116, 101, 116];
    lower_eq_slices(mode, octet.as_slice())
}

/// The value of the option named `name`, ignoring case, if the list has one.
fn find_value<'a>(opts: &'a Vec<Opt>, name: &[u8]) -> (r: Option<&'a [u8]>) {
    let i = option_find(opts, name);
    if i < opts.len() {
        Some(opts[i].value.as_slice())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// The request decision (D-F1-4) and option negotiation (D-F1-7)
// ---------------------------------------------------------------------------

/// The PQ options are both present and well formed (D-F1-7).
fn pq_forms(opts: &Vec<Opt>) -> (r: Option<([u8; 8], [u8; 16])>) {
    let sid = find_value(opts, name_pqsid().as_slice());
    let nonce = find_value(opts, name_pqnonce().as_slice());
    match (sid, nonce) {
        (Some(s), Some(n)) => {
            if check_hex(s, 8) && check_hex(n, 16) {
                Some((hex_to_sid(s), hex_to_nonce(n)))
            } else {
                None
            }
        },
        _ => None,
    }
}

/// D-F1-7: what the responder accepts, and the agreed values.
fn negotiate(opts: &Vec<Opt>, wrq: bool, build: &Build, facts: &Facts) -> (r: Agreed)
    ensures
        r.blksize >= BLKSIZE_MIN || r.blksize == DEFAULT_BLKSIZE,
        r.blksize <= DEFAULT_BLKSIZE || r.blksize <= build.blksize_max,
{
    let mut a = defaults();
    if build.has(F_BLKSIZE) {
        if let Some(v) = find_value(opts, name_blksize().as_slice()) {
            if let Some(x) = parse_decimal(v) {
                if 8 <= x && x <= 65464 {
                    let agreed = if x <= build.blksize_max as u32 {
                        x as u16
                    } else {
                        build.blksize_max
                    };
                    if agreed >= BLKSIZE_MIN {
                        a.blksize = agreed;
                        a.accepted = a.accepted | ACC_BLKSIZE;
                    }
                }
            }
        }
    }
    if build.has(F_TIMEOUT) {
        if let Some(v) = find_value(opts, name_timeout().as_slice()) {
            if let Some(x) = parse_decimal(v) {
                if is_canonical(v) && build.timeout_min_s as u32 <= x && x
                    <= build.timeout_max_s as u32 {
                    a.timeout_s = x as u8;
                    a.accepted = a.accepted | ACC_TIMEOUT;
                }
            }
        }
    }
    if build.has(F_TSIZE) {
        if let Some(v) = find_value(opts, name_tsize().as_slice()) {
            if let Some(x) = parse_decimal(v) {
                if !wrq && x == 0 {
                    a.tsize_known = true;
                    a.tsize = facts.file_size;
                    a.accepted = a.accepted | ACC_TSIZE;
                } else if wrq && is_canonical(v) {
                    a.tsize_known = true;
                    a.tsize = x;
                    a.accepted = a.accepted | ACC_TSIZE;
                }
            }
        }
    }
    if build.has(F_PQ) && facts.session_valid {
        if let Some((sid, nonce)) = pq_forms(opts) {
            a.pq = true;
            a.session_id = sid;
            a.xfer_nonce = nonce;
            a.accepted = a.accepted | ACC_PQ;
        }
    }
    a
}

/// pqt_request_decide (D-F1-4).  `Err(())` is PQT_E_INVALID_ARGUMENT: the
/// packet is not a request.
pub fn request_decide(req: &Packet, build: &Build, facts: &Facts) -> (r: Result<Decision, ()>)
    ensures
        (req is Req) <==> (r is Ok),
        r matches Ok(Decision::Refuse { code }) ==> (code == 1 || code == 2 || code == 3 || code
            == 4 || code == 6),
        r matches Ok(Decision::Proceed { send_oack, agreed }) ==> (send_oack <==> agreed.accepted
            != 0),
{
    let (wrq, mode, options) = match req {
        Packet::Req { wrq, mode, options, .. } => (*wrq, mode, options),
        _ => {
            return Err(());
        },
    };
    // 2. A WRQ only in a build with the Write feature.
    if wrq && !build.has(F_WRITE) {
        return Ok(Decision::Refuse { code: 4 });
    }
    // 3. The mode is octet, ignoring case (PQT-REQ-103).
    if !is_octet(mode.as_slice()) {
        return Ok(Decision::Refuse { code: 4 });
    }
    // 4. A protected resource needs PQ, well-formed pqsid and pqnonce, and a
    //    live session (PQT-REQ-310).
    if facts.resource_protected {
        if !build.has(F_PQ) || !facts.session_valid || pq_forms(options).is_none() {
            return Ok(Decision::Refuse { code: 2 });
        }
    }
    // 5. The name resolves inside the served root (PQT-REQ-214).
    if !facts.file_permitted {
        return Ok(Decision::Refuse { code: 2 });
    }
    // 6. RRQ: the file exists.  WRQ: it does not.
    if !wrq && !facts.file_exists {
        return Ok(Decision::Refuse { code: 1 });
    }
    if wrq && facts.file_exists {
        return Ok(Decision::Refuse { code: 6 });
    }
    // Options are negotiated between checks 6 and 7.
    let agreed = negotiate(options, wrq, build, facts);
    // 7. A WRQ's accepted tsize within PQT-PAR-03 and the space available.
    if wrq && agreed.accepted & ACC_TSIZE != 0 {
        if agreed.tsize > build.tsize_max || agreed.tsize > facts.space_available {
            return Ok(Decision::Refuse { code: 3 });
        }
    }
    // 8. An RRQ's file within min(PQT-PAR-03, 65535 x agreed blksize - 1).
    if !wrq {
        let block_ceiling: u64 = 65535 * (agreed.blksize as u64) - 1;
        if facts.file_size > build.tsize_max || facts.file_size as u64 > block_ceiling {
            return Ok(Decision::Refuse { code: 3 });
        }
    }
    Ok(Decision::Proceed { send_oack: agreed.accepted != 0, agreed })
}

/// The responder's OACK: exactly the accepted options, lowercase, in the
/// order of D-F1-7, decimals without leading zeros, built from `agreed`.
pub fn build_oack(agreed: &Agreed) -> (r: Packet)
    ensures
        r is Oack,
{
    let mut options: Vec<Opt> = Vec::new();
    if agreed.accepted & ACC_BLKSIZE != 0 {
        options.push(Opt { name: name_blksize(), value: fmt_decimal(agreed.blksize as u32) });
    }
    if agreed.accepted & ACC_TIMEOUT != 0 {
        options.push(Opt { name: name_timeout(), value: fmt_decimal(agreed.timeout_s as u32) });
    }
    if agreed.accepted & ACC_TSIZE != 0 {
        options.push(Opt { name: name_tsize(), value: fmt_decimal(agreed.tsize) });
    }
    if agreed.accepted & ACC_PQ != 0 {
        options.push(Opt { name: name_pqsid(), value: to_hex(agreed.session_id.as_slice()) });
        options.push(Opt { name: name_pqnonce(), value: to_hex(agreed.xfer_nonce.as_slice()) });
    }
    Packet::Oack { options }
}

// ---------------------------------------------------------------------------
// The initiator's domain and OACK check (D-F1-6)
// ---------------------------------------------------------------------------

fn is_known_option(name: &[u8]) -> bool {
    lower_eq_slices(name, name_blksize().as_slice()) || lower_eq_slices(
        name,
        name_timeout().as_slice(),
    ) || lower_eq_slices(name, name_tsize().as_slice()) || lower_eq_slices(
        name,
        name_pqsid().as_slice(),
    ) || lower_eq_slices(name, name_pqnonce().as_slice())
}

fn bytes_eq(a: &[u8], b: &[u8]) -> (r: bool)
    ensures
        r == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len()
        invariant
            a.len() == b.len(),
            0 <= i <= a.len(),
            forall|k: int| 0 <= k < i ==> a@[k] == b@[k],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    true
}

/// D-F1-6, the initiator's domain: the requests an initiator may send.
pub fn in_domain(req: &Packet, cfg: &Config) -> bool {
    // 1. role INITIATOR and an opcode matching the direction.
    if cfg.role != Role::Initiator {
        return false;
    }
    let (wrq, mode, options) = match req {
        Packet::Req { wrq, mode, options, .. } => (*wrq, mode, options),
        _ => {
            return false;
        },
    };
    if wrq != (cfg.direction == Direction::Write) {
        return false;
    }
    // 2. pqt_encode accepts it.
    if encode(req).is_none() {
        return false;
    }
    // 3. mode octet.
    if !is_octet(mode.as_slice()) {
        return false;
    }
    // 4. no option but the five.
    let mut i = 0;
    while i < options.len()
        decreases options.len() - i,
    {
        if !is_known_option(options[i].name.as_slice()) {
            return false;
        }
        i += 1;
    }
    // 5. blksize: canonical decimal, 8 .. cfg.blksize_max.
    if let Some(v) = find_value(options, name_blksize().as_slice()) {
        match parse_decimal(v) {
            Some(x) => {
                if !is_canonical(v) || x < 8 || x > cfg.blksize_max as u32 {
                    return false;
                }
            },
            None => {
                return false;
            },
        }
    }
    // 6. timeout: canonical decimal, 1 .. 255.
    if let Some(v) = find_value(options, name_timeout().as_slice()) {
        match parse_decimal(v) {
            Some(x) => {
                if !is_canonical(v) || x < 1 || x > 255 {
                    return false;
                }
            },
            None => {
                return false;
            },
        }
    }
    // 7. tsize: "0" on a read; canonical and at most tsize_max on a write.
    if let Some(v) = find_value(options, name_tsize().as_slice()) {
        if !wrq {
            if !(v.len() == 1 && v[0] == 48) {
                return false;
            }
        } else {
            match parse_decimal(v) {
                Some(x) => {
                    if !is_canonical(v) || x > cfg.tsize_max {
                        return false;
                    }
                },
                None => {
                    return false;
                },
            }
        }
    }
    // 8. pqsid and pqnonce together, well formed; both when pq_required.
    let sid = find_value(options, name_pqsid().as_slice());
    let nonce = find_value(options, name_pqnonce().as_slice());
    match (sid, nonce) {
        (None, None) => !cfg.pq_required,
        (Some(s), Some(n)) => check_hex(s, 8) && check_hex(n, 16),
        _ => false,
    }
}

/// D-F1-6, the three build conditions.
pub fn build_conditions(req: &Packet, cfg: &Config, build: &Build) -> bool {
    let options = match req {
        Packet::Req { options, .. } => options,
        _ => {
            return false;
        },
    };
    if options.len() > build.max_options as usize {
        return false;
    }
    if find_value(options, name_blksize().as_slice()).is_some() && !build.has(F_BLKSIZE) {
        return false;
    }
    if find_value(options, name_timeout().as_slice()).is_some() && !build.has(F_TIMEOUT) {
        return false;
    }
    if find_value(options, name_tsize().as_slice()).is_some() && !build.has(F_TSIZE) {
        return false;
    }
    if (find_value(options, name_pqsid().as_slice()).is_some() || find_value(
        options,
        name_pqnonce().as_slice(),
    ).is_some()) && !build.has(F_PQ) {
        return false;
    }
    if cfg.direction == Direction::Write && !build.has(F_WRITE) {
        return false;
    }
    cfg.pq_required == build.has(F_PQ_REQUIRED)
}

/// pqt_oack_check (D-F1-6).  `None` is REJECT; `Some(agreed)` is ACCEPT.
pub fn oack_check(req: &Packet, oack: &Packet, cfg: &Config) -> (r: Option<Agreed>)
    ensures
        r matches Some(a) ==> a.blksize >= BLKSIZE_MIN,
        r matches Some(a) ==> (cfg.pq_required ==> a.pq),
{
    if !in_domain(req, cfg) {
        return None;
    }
    let (wrq, ropts) = match req {
        Packet::Req { wrq, options, .. } => (*wrq, options),
        _ => {
            return None;
        },
    };
    let oopts = match oack {
        Packet::Oack { options } => options,
        _ => {
            return None;
        },
    };
    // Every option the OACK names was requested.
    let mut i = 0;
    while i < oopts.len()
        decreases oopts.len() - i,
    {
        if option_find(ropts, oopts[i].name.as_slice()) >= ropts.len() {
            return None;
        }
        i += 1;
    }
    let mut a = defaults();
    // blksize: a decimal, at least 8, at most the requested value.
    if let Some(v) = find_value(oopts, name_blksize().as_slice()) {
        let requested = match find_value(ropts, name_blksize().as_slice()) {
            Some(rv) => parse_decimal(rv),
            None => None,
        };
        match (parse_decimal(v), requested) {
            (Some(x), Some(rx)) => {
                if x < 8 || x > rx || x > 65535 {
                    return None;
                }
                a.blksize = x as u16;
                a.accepted = a.accepted | ACC_BLKSIZE;
            },
            _ => {
                return None;
            },
        }
    }
    // timeout: octet for octet the requested value.
    if let Some(v) = find_value(oopts, name_timeout().as_slice()) {
        match find_value(ropts, name_timeout().as_slice()) {
            Some(rv) => {
                if !bytes_eq(v, rv) {
                    return None;
                }
                match parse_decimal(v) {
                    Some(x) => {
                        if x > 255 {
                            return None;
                        }
                        a.timeout_s = x as u8;
                        a.accepted = a.accepted | ACC_TIMEOUT;
                    },
                    None => {
                        return None;
                    },
                }
            },
            None => {
                return None;
            },
        }
    }
    // tsize: a decimal; on a read within tsize_max and the block ceiling, on
    // a write octet for octet the requested value.
    if let Some(v) = find_value(oopts, name_tsize().as_slice()) {
        match parse_decimal(v) {
            Some(x) => {
                if !wrq {
                    let ceiling: u64 = 65535 * (a.blksize as u64) - 1;
                    if x > cfg.tsize_max || x as u64 > ceiling {
                        return None;
                    }
                } else {
                    match find_value(ropts, name_tsize().as_slice()) {
                        Some(rv) => {
                            if !bytes_eq(v, rv) {
                                return None;
                            }
                        },
                        None => {
                            return None;
                        },
                    }
                }
                a.tsize_known = true;
                a.tsize = x;
                a.accepted = a.accepted | ACC_TSIZE;
            },
            None => {
                return None;
            },
        }
    }
    // pqsid and pqnonce: unchanged, and together.
    let osid = find_value(oopts, name_pqsid().as_slice());
    let ononce = find_value(oopts, name_pqnonce().as_slice());
    let rsid = find_value(ropts, name_pqsid().as_slice());
    let rnonce = find_value(ropts, name_pqnonce().as_slice());
    match (osid, ononce, rsid, rnonce) {
        (None, None, _, _) => {
            if cfg.pq_required {
                return None;
            }
        },
        (Some(s), Some(n), Some(rs), Some(rn)) => {
            if !bytes_eq(s, rs) || !bytes_eq(n, rn) || !check_hex(s, 8) || !check_hex(n, 16) {
                return None;
            }
            a.pq = true;
            a.session_id = hex_to_sid(s);
            a.xfer_nonce = hex_to_nonce(n);
            a.accepted = a.accepted | ACC_PQ;
        },
        _ => {
            return None;
        },
    }
    Some(a)
}

} // verus!
