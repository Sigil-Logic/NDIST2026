//! F2: the packet and option codec (PQT-REQ-101 .. PQT-REQ-110).
//!
//! The specification is `spec_decode`, a transcription of 06-design.md
//! D-F2-3 (the decode order), and `spec_encode`, a transcription of D-F2-1 and
//! D-F2-2 (the wire formats).  `decode` and `encode` are proved equal to them.
//! `lemma_encode_decode` and `lemma_decode_encode` are the two halves of the
//! round trip of PQT-REQ-107.
//!
//! Decoding allocates nothing (PQT-REQ-106): a decoded `Pkt` holds spans into
//! the datagram, and `decode` proves every span lies inside it (PQT-SC-106.2).
//! Totality (PQT-SC-106.1) is the fact that `decode` is a Verus-verified
//! function with no precondition on the datagram: it cannot panic, overflow,
//! or index out of bounds, and it returns for every input.

use vstd::prelude::*;
use vstd::slice::slice_subrange;

verus! {

// ---------------------------------------------------------------------------
// Opcodes (PQT-REQ-101; D-F2-2 for the PQ ones)
// ---------------------------------------------------------------------------

pub const OP_RRQ: u16 = 1;
pub const OP_WRQ: u16 = 2;
pub const OP_DATA: u16 = 3;
pub const OP_ACK: u16 = 4;
pub const OP_ERROR: u16 = 5;
pub const OP_OACK: u16 = 6;
pub const OP_KEMINIT: u16 = 0x4B49;
pub const OP_KEMREPLY: u16 = 0x4B52;
pub const OP_ADATA: u16 = 0x4144;
pub const OP_AACK: u16 = 0x4141;

pub const REQUEST_MAX_LEN: usize = 512;  // RFC 2347
pub const OPTIONS_CAP: usize = 16;  // PQT-PAR-05 reference value
pub const BLKSIZE_RFC_MAX: u16 = 65464;  // RFC 2348
pub const KEMINIT_LEN: usize = 1124;  // 2 + 1 + 1 + 32 + 1088
pub const KEMREPLY_LEN: usize = 44;  // 2 + 1 + 1 + 8 + 32
pub const TAG_LEN: usize = 32;
pub const AACK_LEN: usize = 36;  // 2 + 2 + 32
pub const HS_NONCE_LEN: usize = 32;
pub const KEM_CT_LEN: usize = 1088;
pub const SID_LEN: usize = 8;

/// Why a datagram failed to decode (pqt_decode_error).
#[derive(Clone, Copy, Debug)]
pub enum DecErr {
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
}

/// The limits a decode runs under (pqt_codec_limits).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_payload: u16,
    pub max_options: u16,
    pub pq_enabled: bool,
}

// ---------------------------------------------------------------------------
// The abstract packet
// ---------------------------------------------------------------------------

pub type Bytes = Seq<u8>;

pub type SpecOpt = (Seq<u8>, Seq<u8>);

/// A packet as the specification sees it: octet strings, no spans.
pub enum SpecPacket {
    Req { wrq: bool, filename: Seq<u8>, mode: Seq<u8>, options: Seq<SpecOpt> },
    Data { block: u16, payload: Seq<u8> },
    Ack { block: u16 },
    Error { code: u16, msg: Seq<u8> },
    Oack { options: Seq<SpecOpt> },
    KemInit { version: u8, suite: u8, nonce: Seq<u8>, ct: Seq<u8> },
    KemReply { version: u8, suite: u8, sid: Seq<u8>, confirm: Seq<u8> },
    AData { block: u16, payload: Seq<u8>, tag: Seq<u8> },
    AAck { block: u16, tag: Seq<u8> },
}

// ---------------------------------------------------------------------------
// Specification helpers
// ---------------------------------------------------------------------------

pub open spec fn be16(hi: u8, lo: u8) -> u16 {
    (hi as int * 256 + lo as int) as u16
}

pub open spec fn be16_seq(x: u16) -> Seq<u8> {
    seq![(x / 256) as u8, (x % 256) as u8]
}

/// The index of the first zero octet at or after `from`, or `s.len()`.
pub open spec fn find_zero(s: Seq<u8>, from: int) -> int
    decreases s.len() - from,
{
    if from >= s.len() {
        s.len() as int
    } else if s[from] == 0 {
        from
    } else {
        find_zero(s, from + 1)
    }
}

pub open spec fn no_zero(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> s[i] != 0
}

/// ASCII lower-casing: `lower(x)` of D-F2 notation.
pub open spec fn lower(b: u8) -> u8 {
    if 65 <= b && b <= 90 {
        (b + 32) as u8
    } else {
        b
    }
}

/// Equality ignoring ASCII case (PQT-REQ-109).
pub open spec fn lower_eq(a: Seq<u8>, b: Seq<u8>) -> bool {
    a.len() == b.len() && forall|i: int| 0 <= i < a.len() ==> lower(a[i]) == lower(b[i])
}

pub open spec fn name_dup_in(acc: Seq<SpecOpt>, name: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < acc.len() && lower_eq(#[trigger] acc[i].0, name)
}

// ---------------------------------------------------------------------------
// spec_decode: D-F2-3, read from the front, first failure wins
// ---------------------------------------------------------------------------

/// The option list, read pair by pair until the datagram ends (D-F2-3).
pub open spec fn spec_parse_opts(dg: Seq<u8>, pos: int, maxo: int, acc: Seq<SpecOpt>) -> Result<
    Seq<SpecOpt>,
    DecErr,
>
    decreases dg.len() - pos,
    via parse_opts_decreases
{
    if pos >= dg.len() {
        Ok(acc)
    } else if acc.len() >= maxo {
        Err(DecErr::TooManyOptions)
    } else {
        let ne = find_zero(dg, pos);
        if ne >= dg.len() {
            Err(DecErr::IncompleteOption)
        } else if ne == pos {
            Err(DecErr::EmptyOptionName)
        } else if name_dup_in(acc, dg.subrange(pos, ne)) {
            Err(DecErr::DuplicateOption)
        } else {
            let ve = find_zero(dg, ne + 1);
            if ve >= dg.len() {
                Err(DecErr::IncompleteOption)
            } else {
                spec_parse_opts(
                    dg,
                    ve + 1,
                    maxo,
                    acc.push((dg.subrange(pos, ne), dg.subrange(ne + 1, ve))),
                )
            }
        }
    }
}

#[via_fn]
proof fn parse_opts_decreases(dg: Seq<u8>, pos: int, maxo: int, acc: Seq<SpecOpt>) {
    if pos < dg.len() && acc.len() < maxo {
        let ne = find_zero(dg, pos);
        lemma_find_zero_bounds(dg, pos);
        if ne < dg.len() && ne != pos {
            lemma_find_zero_bounds(dg, ne + 1);
        }
    }
}

/// RRQ and WRQ (D-F2-3, first row).
pub open spec fn spec_decode_req(dg: Seq<u8>, lim: Limits, op: u16) -> Result<SpecPacket, DecErr> {
    let n = dg.len() as int;
    if n > REQUEST_MAX_LEN {
        Err(DecErr::RequestTooLong)
    } else {
        let fe = find_zero(dg, 2);
        if fe >= n {
            Err(DecErr::UnterminatedFilename)
        } else if fe == 2 {
            Err(DecErr::EmptyFilename)
        } else {
            let me = find_zero(dg, fe + 1);
            if me >= n {
                Err(DecErr::UnterminatedMode)
            } else {
                match spec_parse_opts(dg, me + 1, lim.max_options as int, Seq::empty()) {
                    Ok(o) => Ok(
                        SpecPacket::Req {
                            wrq: op == OP_WRQ,
                            filename: dg.subrange(2, fe),
                            mode: dg.subrange(fe + 1, me),
                            options: o,
                        },
                    ),
                    Err(e) => Err(e),
                }
            }
        }
    }
}

pub open spec fn spec_decode_data(dg: Seq<u8>, lim: Limits) -> Result<SpecPacket, DecErr> {
    let n = dg.len() as int;
    if n < 4 {
        Err(DecErr::ShortHeader)
    } else if n - 4 > lim.max_payload {
        Err(DecErr::PayloadTooLong)
    } else {
        Ok(SpecPacket::Data { block: be16(dg[2], dg[3]), payload: dg.subrange(4, n) })
    }
}

pub open spec fn spec_decode_ack(dg: Seq<u8>) -> Result<SpecPacket, DecErr> {
    let n = dg.len() as int;
    if n < 4 {
        Err(DecErr::ShortHeader)
    } else if n > 4 {
        Err(DecErr::BadLength)
    } else {
        Ok(SpecPacket::Ack { block: be16(dg[2], dg[3]) })
    }
}

pub open spec fn spec_decode_error(dg: Seq<u8>) -> Result<SpecPacket, DecErr> {
    let n = dg.len() as int;
    if n < 4 {
        Err(DecErr::ShortHeader)
    } else {
        let z = find_zero(dg, 4);
        if z >= n {
            Err(DecErr::UnterminatedMessage)
        } else if z + 1 != n {
            Err(DecErr::TrailingBytes)
        } else {
            Ok(SpecPacket::Error { code: be16(dg[2], dg[3]), msg: dg.subrange(4, z) })
        }
    }
}

pub open spec fn spec_decode_oack(dg: Seq<u8>, lim: Limits) -> Result<SpecPacket, DecErr> {
    if dg.len() == 2 {
        Err(DecErr::EmptyOack)
    } else {
        match spec_parse_opts(dg, 2, lim.max_options as int, Seq::empty()) {
            Ok(o) => Ok(SpecPacket::Oack { options: o }),
            Err(e) => Err(e),
        }
    }
}

/// KEMINIT and KEMREPLY (PQT-REQ-110).
pub open spec fn spec_decode_hs(dg: Seq<u8>, op: u16) -> Result<SpecPacket, DecErr> {
    let n = dg.len() as int;
    if n < 4 {
        Err(DecErr::ShortHeader)
    } else if dg[2] != 1 || dg[3] != 1 {
        Err(DecErr::BadHsVersion)
    } else if op == OP_KEMINIT {
        if n != KEMINIT_LEN {
            Err(DecErr::BadLength)
        } else {
            Ok(
                SpecPacket::KemInit {
                    version: dg[2],
                    suite: dg[3],
                    nonce: dg.subrange(4, 36),
                    ct: dg.subrange(36, n),
                },
            )
        }
    } else {
        if n != KEMREPLY_LEN {
            Err(DecErr::BadLength)
        } else {
            Ok(
                SpecPacket::KemReply {
                    version: dg[2],
                    suite: dg[3],
                    sid: dg.subrange(4, 12),
                    confirm: dg.subrange(12, n),
                },
            )
        }
    }
}

pub open spec fn spec_decode_adata(dg: Seq<u8>, lim: Limits) -> Result<SpecPacket, DecErr> {
    let n = dg.len() as int;
    if n < 4 {
        Err(DecErr::ShortHeader)
    } else if n < 36 {
        Err(DecErr::BadLength)
    } else if n - 36 > lim.max_payload {
        Err(DecErr::PayloadTooLong)
    } else {
        Ok(
            SpecPacket::AData {
                block: be16(dg[2], dg[3]),
                payload: dg.subrange(4, n - 32),
                tag: dg.subrange(n - 32, n),
            },
        )
    }
}

pub open spec fn spec_decode_aack(dg: Seq<u8>) -> Result<SpecPacket, DecErr> {
    let n = dg.len() as int;
    if n < 4 {
        Err(DecErr::ShortHeader)
    } else if n != AACK_LEN {
        Err(DecErr::BadLength)
    } else {
        Ok(SpecPacket::AAck { block: be16(dg[2], dg[3]), tag: dg.subrange(4, n) })
    }
}

/// pqt_decode's specification: D-F2-3, read from the front, first failure
/// wins.
pub open spec fn spec_decode(dg: Seq<u8>, lim: Limits) -> Result<SpecPacket, DecErr> {
    if dg.len() == 0 {
        Err(DecErr::Empty)
    } else if dg.len() == 1 {
        Err(DecErr::ShortHeader)
    } else {
        let op = be16(dg[0], dg[1]);
        if op == OP_RRQ || op == OP_WRQ {
            spec_decode_req(dg, lim, op)
        } else if op == OP_DATA {
            spec_decode_data(dg, lim)
        } else if op == OP_ACK {
            spec_decode_ack(dg)
        } else if op == OP_ERROR {
            spec_decode_error(dg)
        } else if op == OP_OACK {
            spec_decode_oack(dg, lim)
        } else if lim.pq_enabled && (op == OP_KEMINIT || op == OP_KEMREPLY) {
            spec_decode_hs(dg, op)
        } else if lim.pq_enabled && op == OP_ADATA {
            spec_decode_adata(dg, lim)
        } else if lim.pq_enabled && op == OP_AACK {
            spec_decode_aack(dg)
        } else {
            Err(DecErr::UnknownOpcode)
        }
    }
}

// ---------------------------------------------------------------------------
// spec_encode: D-F2-1 and D-F2-2, and what the encoder refuses (D-F2-4)
// ---------------------------------------------------------------------------

pub open spec fn enc_opts(o: Seq<SpecOpt>) -> Seq<u8>
    decreases o.len(),
{
    if o.len() == 0 {
        Seq::empty()
    } else {
        enc_opts(o.drop_last()) + o.last().0 + seq![0u8] + o.last().1 + seq![0u8]
    }
}

pub open spec fn spec_encode(p: SpecPacket) -> Seq<u8> {
    match p {
        SpecPacket::Req { wrq, filename, mode, options } => be16_seq(
            if wrq {
                OP_WRQ
            } else {
                OP_RRQ
            },
        ) + filename + seq![0u8] + mode + seq![0u8] + enc_opts(options),
        SpecPacket::Data { block, payload } => be16_seq(OP_DATA) + be16_seq(block) + payload,
        SpecPacket::Ack { block } => be16_seq(OP_ACK) + be16_seq(block),
        SpecPacket::Error { code, msg } => be16_seq(OP_ERROR) + be16_seq(code) + msg + seq![0u8],
        SpecPacket::Oack { options } => be16_seq(OP_OACK) + enc_opts(options),
        SpecPacket::KemInit { version, suite, nonce, ct } => be16_seq(OP_KEMINIT) + seq![
            version,
            suite,
        ] + nonce + ct,
        SpecPacket::KemReply { version, suite, sid, confirm } => be16_seq(OP_KEMREPLY) + seq![
            version,
            suite,
        ] + sid + confirm,
        SpecPacket::AData { block, payload, tag } => be16_seq(OP_ADATA) + be16_seq(block) + payload
            + tag,
        SpecPacket::AAck { block, tag } => be16_seq(OP_AACK) + be16_seq(block) + tag,
    }
}

/// Option lists the encoder accepts: at most 16, names non-empty, no zero
/// octet in any string, and no name twice ignoring case.
pub open spec fn opts_ok(o: Seq<SpecOpt>) -> bool {
    &&& o.len() <= OPTIONS_CAP
    &&& forall|i: int|
        0 <= i < o.len() ==> (#[trigger] o[i]).0.len() > 0 && no_zero(o[i].0) && no_zero(o[i].1)
    &&& forall|i: int, j: int| 0 <= i < j < o.len() ==> !lower_eq(#[trigger] o[i].0, #[trigger] o[j].0)
}

/// D-F2-4: the packets `pqt_encode` accepts, exactly those whose encoding
/// decodes back to them under the most permissive limits.
pub open spec fn encodable(p: SpecPacket) -> bool {
    match p {
        SpecPacket::Req { wrq, filename, mode, options } => {
            &&& filename.len() > 0
            &&& no_zero(filename)
            &&& no_zero(mode)
            &&& opts_ok(options)
            &&& spec_encode(p).len() <= REQUEST_MAX_LEN
        },
        SpecPacket::Data { block, payload } => payload.len() <= BLKSIZE_RFC_MAX,
        SpecPacket::Ack { block } => true,
        SpecPacket::Error { code, msg } => code <= 8 && no_zero(msg),
        SpecPacket::Oack { options } => options.len() > 0 && opts_ok(options),
        SpecPacket::KemInit { version, suite, nonce, ct } => version == 1 && suite == 1
            && nonce.len() == HS_NONCE_LEN && ct.len() == KEM_CT_LEN,
        SpecPacket::KemReply { version, suite, sid, confirm } => version == 1 && suite == 1
            && sid.len() == SID_LEN && confirm.len() == TAG_LEN,
        SpecPacket::AData { block, payload, tag } => payload.len() <= BLKSIZE_RFC_MAX && tag.len()
            == TAG_LEN,
        SpecPacket::AAck { block, tag } => tag.len() == TAG_LEN,
    }
}

pub open spec fn permissive() -> Limits {
    Limits { max_payload: BLKSIZE_RFC_MAX, max_options: OPTIONS_CAP as u16, pq_enabled: true }
}

// ---------------------------------------------------------------------------
// Lemmas
// ---------------------------------------------------------------------------

pub proof fn lemma_find_zero_bounds(s: Seq<u8>, from: int)
    requires
        from <= s.len(),
    ensures
        from <= find_zero(s, from) <= s.len(),
        find_zero(s, from) < s.len() ==> s[find_zero(s, from)] == 0,
        forall|i: int| from <= i < find_zero(s, from) ==> s[i] != 0,
    decreases s.len() - from,
{
    if from < s.len() && s[from] != 0 {
        lemma_find_zero_bounds(s, from + 1);
    }
}

/// `find_zero` skips a run of non-zero octets and stops at the zero after it.
pub proof fn lemma_find_zero_at(s: Seq<u8>, from: int, z: int)
    requires
        0 <= from <= z < s.len(),
        s[z] == 0,
        forall|i: int| from <= i < z ==> s[i] != 0,
    ensures
        find_zero(s, from) == z,
    decreases z - from,
{
    if from < z {
        lemma_find_zero_at(s, from + 1, z);
    }
}

/// `find_zero` finds nothing in a run of non-zero octets to the end.
pub proof fn lemma_find_zero_none(s: Seq<u8>, from: int)
    requires
        0 <= from <= s.len(),
        forall|i: int| from <= i < s.len() ==> s[i] != 0,
    ensures
        find_zero(s, from) == s.len(),
    decreases s.len() - from,
{
    if from < s.len() {
        lemma_find_zero_none(s, from + 1);
    }
}

pub proof fn lemma_be16_roundtrip(x: u16)
    ensures
        be16(be16_seq(x)[0], be16_seq(x)[1]) == x,
{
    assert(x == (x / 256) * 256 + x % 256) by (nonlinear_arith);
    assert((x / 256) < 256) by (nonlinear_arith);
}

pub proof fn lemma_be16_seq_of(hi: u8, lo: u8)
    ensures
        be16_seq(be16(hi, lo)) =~= seq![hi, lo],
{
    let x = be16(hi, lo);
    assert(x == hi as int * 256 + lo as int);
    assert(x / 256 == hi as int) by (nonlinear_arith)
        requires
            x == hi as int * 256 + lo as int,
            0 <= lo < 256,
    ;
    assert(x % 256 == lo as int) by (nonlinear_arith)
        requires
            x == hi as int * 256 + lo as int,
            0 <= lo < 256,
    ;
}

proof fn lemma_enc_opts_take(o: Seq<SpecOpt>, k: int)
    requires
        0 <= k < o.len(),
    ensures
        enc_opts(o.take(k + 1)) =~= enc_opts(o.take(k)) + o[k].0 + seq![0u8] + o[k].1 + seq![
            0u8,
        ],
{
    assert(o.take(k + 1).drop_last() =~= o.take(k));
    assert(o.take(k + 1).last() == o[k]);
}

/// Decoding an encoded option list from position `pos_k`, having already
/// read the first `k` options, reads the rest and yields them all.
proof fn lemma_parse_enc_opts(prefix: Seq<u8>, o: Seq<SpecOpt>, k: int, maxo: int)
    requires
        opts_ok(o),
        o.len() <= maxo,
        0 <= k <= o.len(),
    ensures
        spec_parse_opts(
            prefix + enc_opts(o),
            (prefix.len() + enc_opts(o.take(k)).len()) as int,
            maxo,
            o.take(k),
        ) == Ok::<Seq<SpecOpt>, DecErr>(o),
    decreases o.len() - k,
{
    let dg = prefix + enc_opts(o);
    let pos = (prefix.len() + enc_opts(o.take(k)).len()) as int;
    lemma_enc_opts_split(o, k);
    // dg == prefix + enc_opts(take(k)) + enc_opts(rest)
    if k == o.len() {
        assert(o.take(k) =~= o);
        assert(pos == dg.len());
    } else {
        lemma_enc_opts_take(o, k);
        let name = o[k].0;
        let value = o[k].1;
        let tail = dg.subrange(pos, dg.len() as int);
        lemma_enc_opts_split(o, k + 1);
        assert(enc_opts(o.take(k + 1)).len() == enc_opts(o.take(k)).len() + name.len() + 1
            + value.len() + 1);
        let ne = pos + name.len() as int;
        let ve = ne + 1 + value.len() as int;
        assert(dg.len() >= ve + 1);
        // The octets of name and value sit where they should.
        assert forall|i: int| 0 <= i < name.len() implies dg[pos + i] == name[i] by {
            assert(dg[pos + i] == (prefix + enc_opts(o.take(k + 1)))[pos + i]);
        }
        assert(dg[ne] == 0) by {
            assert(dg[ne] == (prefix + enc_opts(o.take(k + 1)))[ne]);
        }
        assert forall|i: int| 0 <= i < value.len() implies dg[ne + 1 + i] == value[i] by {
            assert(dg[ne + 1 + i] == (prefix + enc_opts(o.take(k + 1)))[ne + 1 + i]);
        }
        assert(dg[ve] == 0) by {
            assert(dg[ve] == (prefix + enc_opts(o.take(k + 1)))[ve]);
        }
        assert(o[k].0.len() > 0 && no_zero(name) && no_zero(value));
        assert forall|i: int| pos <= i < ne implies dg[i] != 0 by {
            assert(dg[pos + (i - pos)] == name[i - pos]);
        }
        assert forall|i: int| ne + 1 <= i < ve implies dg[i] != 0 by {
            assert(dg[ne + 1 + (i - ne - 1)] == value[i - ne - 1]);
        }
        lemma_find_zero_at(dg, pos, ne);
        lemma_find_zero_at(dg, ne + 1, ve);
        assert(dg.subrange(pos, ne) =~= name);
        assert(dg.subrange(ne + 1, ve) =~= value);
        assert(!name_dup_in(o.take(k), name)) by {
            if name_dup_in(o.take(k), name) {
                let i = choose|i: int| 0 <= i < o.take(k).len() && lower_eq(#[trigger] o.take(k)[i].0, name);
                assert(o.take(k)[i] == o[i]);
                assert(!lower_eq(o[i].0, o[k].0));
            }
        }
        assert(o.take(k).push((name, value)) =~= o.take(k + 1));
        lemma_parse_enc_opts(prefix, o, k + 1, maxo);
    }
}

/// enc_opts(o) == enc_opts(take(k)) + (the encoding of the rest), as a prefix.
proof fn lemma_enc_opts_split(o: Seq<SpecOpt>, k: int)
    requires
        0 <= k <= o.len(),
    ensures
        enc_opts(o.take(k)).len() <= enc_opts(o).len(),
        enc_opts(o).subrange(0, enc_opts(o.take(k)).len() as int) =~= enc_opts(o.take(k)),
    decreases o.len() - k,
{
    if k == o.len() {
        assert(o.take(k) =~= o);
    } else {
        lemma_enc_opts_split(o, k + 1);
        lemma_enc_opts_take(o, k);
        let a = enc_opts(o.take(k));
        let b = enc_opts(o.take(k + 1));
        assert(b.subrange(0, a.len() as int) =~= a);
        assert(enc_opts(o).subrange(0, a.len() as int) =~= b.subrange(0, a.len() as int));
    }
}

proof fn lemma_encode_decode_req(p: SpecPacket)
    requires
        encodable(p),
        p is Req,
    ensures
        spec_decode(spec_encode(p), permissive()) == Ok::<SpecPacket, DecErr>(p),
{
    let dg = spec_encode(p);
    match p {
        SpecPacket::Req { wrq, filename, mode, options } => {
    let op: u16 = if wrq {
        OP_WRQ
    } else {
        OP_RRQ
    };
    lemma_be16_roundtrip(op);
    let fe = 2 + filename.len() as int;
    let me = fe + 1 + mode.len() as int;
    let prefix = be16_seq(op) + filename + seq![0u8] + mode + seq![0u8];
    assert(dg =~= prefix + enc_opts(options));
    assert(dg[0] == be16_seq(op)[0] && dg[1] == be16_seq(op)[1]);
    assert forall|i: int| 2 <= i < fe implies dg[i] != 0 by {
        assert(dg[i] == filename[i - 2]);
    }
    assert(dg[fe] == 0);
    lemma_find_zero_at(dg, 2, fe);
    assert forall|i: int| fe + 1 <= i < me implies dg[i] != 0 by {
        assert(dg[i] == mode[i - fe - 1]);
    }
    assert(dg[me] == 0);
    lemma_find_zero_at(dg, fe + 1, me);
    assert(dg.subrange(2, fe) =~= filename);
    assert(dg.subrange(fe + 1, me) =~= mode);
    assert(options.take(0) =~= Seq::<SpecOpt>::empty());
    assert(enc_opts(options.take(0)) =~= Seq::<u8>::empty());
    lemma_parse_enc_opts(prefix, options, 0, 16);
    assert(prefix.len() == me + 1);
    assert(spec_decode_req(dg, permissive(), op) == Ok::<SpecPacket, DecErr>(p));
        },
        _ => {},
    }
}

proof fn lemma_encode_decode_oack(p: SpecPacket)
    requires
        encodable(p),
        p is Oack,
    ensures
        spec_decode(spec_encode(p), permissive()) == Ok::<SpecPacket, DecErr>(p),
{
    let dg = spec_encode(p);
    match p {
        SpecPacket::Oack { options } => {
    lemma_be16_roundtrip(OP_OACK);
    let prefix = be16_seq(OP_OACK);
    assert(dg =~= prefix + enc_opts(options));
    assert(options.take(0) =~= Seq::<SpecOpt>::empty());
    assert(enc_opts(options.take(0)) =~= Seq::<u8>::empty());
    lemma_parse_enc_opts(prefix, options, 0, 16);
    // A non-empty option list encodes to at least two octets.
    lemma_enc_opts_take(options, 0);
    lemma_enc_opts_split(options, 1);
    assert(dg.len() > 2);
    assert(spec_decode_oack(dg, permissive()) == Ok::<SpecPacket, DecErr>(p));
        },
        _ => {},
    }
}

proof fn lemma_encode_decode_error(p: SpecPacket)
    requires
        encodable(p),
        p is Error,
    ensures
        spec_decode(spec_encode(p), permissive()) == Ok::<SpecPacket, DecErr>(p),
{
    let dg = spec_encode(p);
    match p {
        SpecPacket::Error { code, msg } => {
    lemma_be16_roundtrip(OP_ERROR);
    lemma_be16_roundtrip(code);
    let z = 4 + msg.len() as int;
    assert forall|i: int| 4 <= i < z implies dg[i] != 0 by {
        assert(dg[i] == msg[i - 4]);
    }
    lemma_find_zero_at(dg, 4, z);
    assert(dg.subrange(4, z) =~= msg);
    assert(spec_decode_error(dg) == Ok::<SpecPacket, DecErr>(p));
        },
        _ => {},
    }
}

proof fn lemma_encode_decode_fixed(p: SpecPacket)
    requires
        encodable(p),
        !(p is Req || p is Oack || p is Error),
    ensures
        spec_decode(spec_encode(p), permissive()) == Ok::<SpecPacket, DecErr>(p),
{
    let dg = spec_encode(p);
    match p {
        SpecPacket::Data { block, payload } => {
            lemma_be16_roundtrip(OP_DATA);
            lemma_be16_roundtrip(block);
            assert(dg.subrange(4, dg.len() as int) =~= payload);
            assert(spec_decode_data(dg, permissive()) == Ok::<SpecPacket, DecErr>(p));
        },
        SpecPacket::Ack { block } => {
            lemma_be16_roundtrip(OP_ACK);
            lemma_be16_roundtrip(block);
            assert(spec_decode_ack(dg) == Ok::<SpecPacket, DecErr>(p));
        },
        SpecPacket::KemInit { version, suite, nonce, ct } => {
            lemma_be16_roundtrip(OP_KEMINIT);
            assert(dg.subrange(4, 36) =~= nonce);
            assert(dg.subrange(36, dg.len() as int) =~= ct);
            assert(spec_decode_hs(dg, OP_KEMINIT) == Ok::<SpecPacket, DecErr>(p));
        },
        SpecPacket::KemReply { version, suite, sid, confirm } => {
            lemma_be16_roundtrip(OP_KEMREPLY);
            assert(dg.subrange(4, 12) =~= sid);
            assert(dg.subrange(12, dg.len() as int) =~= confirm);
            assert(spec_decode_hs(dg, OP_KEMREPLY) == Ok::<SpecPacket, DecErr>(p));
        },
        SpecPacket::AData { block, payload, tag } => {
            lemma_be16_roundtrip(OP_ADATA);
            lemma_be16_roundtrip(block);
            let n = dg.len() as int;
            assert(dg.subrange(4, n - 32) =~= payload);
            assert(dg.subrange(n - 32, n) =~= tag);
            assert(spec_decode_adata(dg, permissive()) == Ok::<SpecPacket, DecErr>(p));
        },
        SpecPacket::AAck { block, tag } => {
            lemma_be16_roundtrip(OP_AACK);
            lemma_be16_roundtrip(block);
            assert(dg.subrange(4, dg.len() as int) =~= tag);
            assert(spec_decode_aack(dg) == Ok::<SpecPacket, DecErr>(p));
        },
        _ => {},
    }
}

/// PQT-REQ-107, first half: decoding the encoding of a well-formed packet,
/// under the most permissive limits, yields the same packet.
pub proof fn lemma_encode_decode(p: SpecPacket)
    requires
        encodable(p),
    ensures
        spec_decode(spec_encode(p), permissive()) == Ok::<SpecPacket, DecErr>(p),
{
    if p is Req {
        lemma_encode_decode_req(p);
    } else if p is Oack {
        lemma_encode_decode_oack(p);
    } else if p is Error {
        lemma_encode_decode_error(p);
    } else {
        lemma_encode_decode_fixed(p);
    }
}

/// What a successful option parse says about the octets it read.
proof fn lemma_parse_opts_encodes(dg: Seq<u8>, pos: int, maxo: int, acc: Seq<SpecOpt>)
    requires
        0 <= pos <= dg.len(),
        spec_parse_opts(dg, pos, maxo, acc) is Ok,
    ensures
        ({
            let o = spec_parse_opts(dg, pos, maxo, acc)->Ok_0;
            enc_opts(acc) + dg.subrange(pos, dg.len() as int) =~= enc_opts(o)
        }),
    decreases dg.len() - pos,
{
    if pos < dg.len() {
        let ne = find_zero(dg, pos);
        lemma_find_zero_bounds(dg, pos);
        lemma_find_zero_bounds(dg, ne + 1);
        let ve = find_zero(dg, ne + 1);
        let name = dg.subrange(pos, ne);
        let value = dg.subrange(ne + 1, ve);
        let acc2 = acc.push((name, value));
        lemma_parse_opts_encodes(dg, ve + 1, maxo, acc2);
        assert(acc2.drop_last() =~= acc);
        assert(dg.subrange(pos, dg.len() as int) =~= name + seq![0u8] + value + seq![0u8]
            + dg.subrange(ve + 1, dg.len() as int));
    } else {
        assert(dg.subrange(pos, dg.len() as int) =~= Seq::<u8>::empty());
    }
}

proof fn lemma_decode_encode_req(dg: Seq<u8>, lim: Limits)
    requires
        dg.len() >= 2,
        spec_decode_req(dg, lim, be16(dg[0], dg[1])) is Ok,
        be16(dg[0], dg[1]) == OP_RRQ || be16(dg[0], dg[1]) == OP_WRQ,
    ensures
        spec_encode(spec_decode_req(dg, lim, be16(dg[0], dg[1]))->Ok_0) =~= dg,
{
    let n = dg.len() as int;
    lemma_be16_seq_of(dg[0], dg[1]);
    assert(dg.subrange(0, 2) =~= seq![dg[0], dg[1]]);
    let fe = find_zero(dg, 2);
    lemma_find_zero_bounds(dg, 2);
    let me = find_zero(dg, fe + 1);
    lemma_find_zero_bounds(dg, fe + 1);
    lemma_parse_opts_encodes(dg, me + 1, lim.max_options as int, Seq::empty());
    assert(enc_opts(Seq::<SpecOpt>::empty()) =~= Seq::<u8>::empty());
    assert(dg =~= dg.subrange(0, 2) + dg.subrange(2, fe) + seq![0u8] + dg.subrange(fe + 1, me)
        + seq![0u8] + dg.subrange(me + 1, n));
}

proof fn lemma_decode_encode_oack(dg: Seq<u8>, lim: Limits)
    requires
        dg.len() >= 2,
        spec_decode_oack(dg, lim) is Ok,
        be16(dg[0], dg[1]) == OP_OACK,
    ensures
        spec_encode(spec_decode_oack(dg, lim)->Ok_0) =~= dg,
{
    let n = dg.len() as int;
    lemma_be16_seq_of(dg[0], dg[1]);
    assert(dg.subrange(0, 2) =~= seq![dg[0], dg[1]]);
    lemma_parse_opts_encodes(dg, 2, lim.max_options as int, Seq::empty());
    assert(enc_opts(Seq::<SpecOpt>::empty()) =~= Seq::<u8>::empty());
    assert(dg =~= dg.subrange(0, 2) + dg.subrange(2, n));
}

proof fn lemma_decode_encode_error(dg: Seq<u8>)
    requires
        dg.len() >= 2,
        spec_decode_error(dg) is Ok,
        be16(dg[0], dg[1]) == OP_ERROR,
    ensures
        spec_encode(spec_decode_error(dg)->Ok_0) =~= dg,
{
    lemma_be16_seq_of(dg[0], dg[1]);
    lemma_be16_seq_of(dg[2], dg[3]);
    let z = find_zero(dg, 4);
    lemma_find_zero_bounds(dg, 4);
    assert(dg =~= seq![dg[0], dg[1]] + seq![dg[2], dg[3]] + dg.subrange(4, z) + seq![0u8]);
}

/// PQT-REQ-107, second half: encoding the decoding of a datagram that
/// decodes yields the same datagram.  (Option names and the mode keep the
/// case they arrived in, so this holds exactly.)
pub proof fn lemma_decode_encode(dg: Seq<u8>, lim: Limits)
    requires
        spec_decode(dg, lim) is Ok,
    ensures
        spec_encode(spec_decode(dg, lim)->Ok_0) =~= dg,
{
    let n = dg.len() as int;
    let op = be16(dg[0], dg[1]);
    lemma_be16_seq_of(dg[0], dg[1]);
    if op == OP_RRQ || op == OP_WRQ {
        lemma_decode_encode_req(dg, lim);
    } else if op == OP_OACK {
        lemma_decode_encode_oack(dg, lim);
    } else if op == OP_ERROR {
        lemma_decode_encode_error(dg);
    } else if op == OP_DATA || op == OP_ACK || op == OP_ADATA || op == OP_AACK {
        lemma_be16_seq_of(dg[2], dg[3]);
        assert(dg =~= seq![dg[0], dg[1]] + seq![dg[2], dg[3]] + dg.subrange(4, n));
        if op == OP_ADATA {
            assert(dg.subrange(4, n) =~= dg.subrange(4, n - 32) + dg.subrange(n - 32, n));
        }
    } else if op == OP_KEMINIT {
        assert(dg =~= seq![dg[0], dg[1]] + seq![dg[2], dg[3]] + dg.subrange(4, 36) + dg.subrange(
            36,
            n,
        ));
    } else {
        assert(dg =~= seq![dg[0], dg[1]] + seq![dg[2], dg[3]] + dg.subrange(4, 12) + dg.subrange(
            12,
            n,
        ));
    }
}

// ---------------------------------------------------------------------------
// The decoded packet: spans into the datagram
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct Span {
    pub start: usize,
    pub len: usize,
}

impl Span {
    pub open spec fn ok(self, n: nat) -> bool {
        self.start + self.len <= n
    }

    pub open spec fn of(self, dg: Seq<u8>) -> Seq<u8> {
        dg.subrange(self.start as int, self.start + self.len)
    }

    pub fn bytes<'a>(&self, dg: &'a [u8]) -> (r: &'a [u8])
        requires
            self.start + self.len <= dg.len(),
        ensures
            r@ == self.of(dg@),
    {
        slice_subrange(dg, self.start, self.start + self.len)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct OptSpan {
    pub name: Span,
    pub value: Span,
}

/// At most OPTIONS_CAP option pairs, held without allocation.
#[derive(Clone, Copy, Debug)]
pub struct Opts {
    pub count: usize,
    pub arr: [OptSpan; 16],
}

impl Opts {
    pub open spec fn ok(self, n: nat) -> bool {
        &&& self.count <= OPTIONS_CAP
        &&& forall|i: int|
            0 <= i < self.count ==> (#[trigger] self.arr@[i]).name.ok(n) && self.arr@[i].value.ok(
                n,
            )
    }

    pub open spec fn of(self, dg: Seq<u8>) -> Seq<SpecOpt> {
        Seq::new(
            self.count as nat,
            |i: int| (self.arr@[i].name.of(dg), self.arr@[i].value.of(dg)),
        )
    }
}

/// A decoded packet (pqt_packet), every byte field a span of the datagram.
#[derive(Clone, Copy, Debug)]
pub enum Pkt {
    Req { wrq: bool, filename: Span, mode: Span, opts: Opts },
    Data { block: u16, payload: Span },
    Ack { block: u16 },
    Error { code: u16, msg: Span },
    Oack { opts: Opts },
    KemInit { nonce: Span, ct: Span },
    KemReply { sid: Span, confirm: Span },
    AData { block: u16, payload: Span, tag: Span },
    AAck { block: u16, tag: Span },
}

impl Pkt {
    /// PQT-SC-106.2: every span lies wholly inside a datagram of length n.
    pub open spec fn ok(self, n: nat) -> bool {
        match self {
            Pkt::Req { filename, mode, opts, .. } => filename.ok(n) && mode.ok(n) && opts.ok(n),
            Pkt::Data { payload, .. } => payload.ok(n),
            Pkt::Ack { .. } => true,
            Pkt::Error { msg, .. } => msg.ok(n),
            Pkt::Oack { opts } => opts.ok(n),
            Pkt::KemInit { nonce, ct } => nonce.ok(n) && ct.ok(n),
            Pkt::KemReply { sid, confirm } => sid.ok(n) && confirm.ok(n),
            Pkt::AData { payload, tag, .. } => payload.ok(n) && tag.ok(n),
            Pkt::AAck { tag, .. } => tag.ok(n),
        }
    }

    pub open spec fn of(self, dg: Seq<u8>) -> SpecPacket {
        match self {
            Pkt::Req { wrq, filename, mode, opts } => SpecPacket::Req {
                wrq,
                filename: filename.of(dg),
                mode: mode.of(dg),
                options: opts.of(dg),
            },
            Pkt::Data { block, payload } => SpecPacket::Data { block, payload: payload.of(dg) },
            Pkt::Ack { block } => SpecPacket::Ack { block },
            Pkt::Error { code, msg } => SpecPacket::Error { code, msg: msg.of(dg) },
            Pkt::Oack { opts } => SpecPacket::Oack { options: opts.of(dg) },
            Pkt::KemInit { nonce, ct } => SpecPacket::KemInit {
                version: 1,
                suite: 1,
                nonce: nonce.of(dg),
                ct: ct.of(dg),
            },
            Pkt::KemReply { sid, confirm } => SpecPacket::KemReply {
                version: 1,
                suite: 1,
                sid: sid.of(dg),
                confirm: confirm.of(dg),
            },
            Pkt::AData { block, payload, tag } => SpecPacket::AData {
                block,
                payload: payload.of(dg),
                tag: tag.of(dg),
            },
            Pkt::AAck { block, tag } => SpecPacket::AAck { block, tag: tag.of(dg) },
        }
    }
}

// ---------------------------------------------------------------------------
// Executable decoding
// ---------------------------------------------------------------------------

fn exec_find_zero(dg: &[u8], from: usize) -> (r: usize)
    requires
        from <= dg.len(),
    ensures
        r as int == find_zero(dg@, from as int),
{
    let mut i = from;
    while i < dg.len()
        invariant
            from <= i <= dg.len(),
            find_zero(dg@, from as int) == find_zero(dg@, i as int),
        decreases dg.len() - i,
    {
        if dg[i] == 0 {
            return i;
        }
        i += 1;
    }
    i
}

pub fn exec_lower(b: u8) -> (r: u8)
    ensures
        r == lower(b),
{
    if 65 <= b && b <= 90 {
        b + 32
    } else {
        b
    }
}

/// Compare two octet strings ignoring ASCII case (PQT-REQ-109).
pub fn lower_eq_slices(a: &[u8], b: &[u8]) -> (r: bool)
    ensures
        r == lower_eq(a@, b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len()
        invariant
            a.len() == b.len(),
            0 <= i <= a.len(),
            forall|k: int| 0 <= k < i ==> lower(a@[k]) == lower(b@[k]),
        decreases a.len() - i,
    {
        if exec_lower(a[i]) != exec_lower(b[i]) {
            return false;
        }
        i += 1;
    }
    true
}

fn read_be16(dg: &[u8], at: usize) -> (r: u16)
    requires
        at + 2 <= dg.len(),
    ensures
        r == be16(dg@[at as int], dg@[at + 1]),
{
    (dg[at] as u16) * 256 + (dg[at + 1] as u16)
}

#[verifier::loop_isolation(false)]
fn parse_opts(dg: &[u8], start: usize, maxo: usize) -> (r: Result<Opts, DecErr>)
    requires
        start <= dg.len(),
        maxo <= OPTIONS_CAP,
    ensures
        match r {
            Ok(o) => o.ok(dg@.len()) && spec_parse_opts(dg@, start as int, maxo as int, Seq::empty())
                == Ok::<Seq<SpecOpt>, DecErr>(o.of(dg@)),
            Err(e) => spec_parse_opts(dg@, start as int, maxo as int, Seq::empty()) == Err::<
                Seq<SpecOpt>,
                DecErr,
            >(e),
        },
{
    let blank = OptSpan { name: Span { start: 0, len: 0 }, value: Span { start: 0, len: 0 } };
    let mut o = Opts { count: 0, arr: [blank;16] };
    let mut pos = start;
    assert(o.of(dg@) =~= Seq::<SpecOpt>::empty());
    while pos < dg.len()
        invariant
            start <= pos <= dg.len(),
            maxo <= OPTIONS_CAP,
            o.count <= maxo,
            o.ok(dg@.len()),
            spec_parse_opts(dg@, start as int, maxo as int, Seq::empty()) == spec_parse_opts(
                dg@,
                pos as int,
                maxo as int,
                o.of(dg@),
            ),
        decreases dg.len() - pos,
    {
        if o.count >= maxo {
            return Err(DecErr::TooManyOptions);
        }
        let ne = exec_find_zero(dg, pos);
        proof {
            lemma_find_zero_bounds(dg@, pos as int);
        }
        if ne >= dg.len() {
            return Err(DecErr::IncompleteOption);
        }
        if ne == pos {
            return Err(DecErr::EmptyOptionName);
        }
        let name = slice_subrange(dg, pos, ne);
        let mut j = 0;
        while j < o.count
            invariant
                0 <= j <= o.count,
                o.count <= OPTIONS_CAP,
                o.ok(dg@.len()),
                name@ == dg@.subrange(pos as int, ne as int),
                forall|k: int| 0 <= k < j ==> !lower_eq(#[trigger] o.of(dg@)[k].0, name@),
            decreases o.count - j,
        {
            let prev = o.arr[j].name.bytes(dg);
            if lower_eq_slices(prev, name) {
                assert(lower_eq(o.of(dg@)[j as int].0, name@));
                assert(name_dup_in(o.of(dg@), dg@.subrange(pos as int, ne as int)));
                assert(o.of(dg@).len() == o.count);
                assert(spec_parse_opts(dg@, pos as int, maxo as int, o.of(dg@)) == Err::<
                    Seq<SpecOpt>,
                    DecErr,
                >(DecErr::DuplicateOption));
                return Err(DecErr::DuplicateOption);
            }
            j += 1;
        }
        assert(!name_dup_in(o.of(dg@), name@));
        let ve = exec_find_zero(dg, ne + 1);
        proof {
            lemma_find_zero_bounds(dg@, ne + 1);
        }
        if ve >= dg.len() {
            return Err(DecErr::IncompleteOption);
        }
        let ghost before = o.of(dg@);
        let entry = OptSpan {
            name: Span { start: pos, len: ne - pos },
            value: Span { start: ne + 1, len: ve - (ne + 1) },
        };
        o.arr[o.count] = entry;
        o.count = o.count + 1;
        assert(o.of(dg@) =~= before.push(
            (dg@.subrange(pos as int, ne as int), dg@.subrange(ne + 1, ve as int)),
        ));
        pos = ve + 1;
    }
    Ok(o)
}

/// pqt_decode.  Total, bounded, allocation-free, and equal to `spec_decode`.
pub fn decode(dg: &[u8], lim: Limits) -> (r: Result<Pkt, DecErr>)
    requires
        lim.max_options <= OPTIONS_CAP,
    ensures
        match r {
            Ok(p) => p.ok(dg@.len()) && spec_decode(dg@, lim) == Ok::<SpecPacket, DecErr>(
                p.of(dg@),
            ),
            Err(e) => spec_decode(dg@, lim) == Err::<SpecPacket, DecErr>(e),
        },
{
    let n = dg.len();
    if n == 0 {
        return Err(DecErr::Empty);
    }
    if n == 1 {
        return Err(DecErr::ShortHeader);
    }
    let op = read_be16(dg, 0);
    if op == OP_RRQ || op == OP_WRQ {
        if n > REQUEST_MAX_LEN {
            return Err(DecErr::RequestTooLong);
        }
        let fe = exec_find_zero(dg, 2);
        proof {
            lemma_find_zero_bounds(dg@, 2);
        }
        if fe >= n {
            return Err(DecErr::UnterminatedFilename);
        }
        if fe == 2 {
            return Err(DecErr::EmptyFilename);
        }
        let me = exec_find_zero(dg, fe + 1);
        proof {
            lemma_find_zero_bounds(dg@, fe + 1);
        }
        if me >= n {
            return Err(DecErr::UnterminatedMode);
        }
        match parse_opts(dg, me + 1, lim.max_options as usize) {
            Ok(opts) => Ok(
                Pkt::Req {
                    wrq: op == OP_WRQ,
                    filename: Span { start: 2, len: fe - 2 },
                    mode: Span { start: fe + 1, len: me - (fe + 1) },
                    opts,
                },
            ),
            Err(e) => Err(e),
        }
    } else if op == OP_DATA {
        if n < 4 {
            return Err(DecErr::ShortHeader);
        }
        if n - 4 > lim.max_payload as usize {
            return Err(DecErr::PayloadTooLong);
        }
        Ok(Pkt::Data { block: read_be16(dg, 2), payload: Span { start: 4, len: n - 4 } })
    } else if op == OP_ACK {
        if n < 4 {
            return Err(DecErr::ShortHeader);
        }
        if n > 4 {
            return Err(DecErr::BadLength);
        }
        Ok(Pkt::Ack { block: read_be16(dg, 2) })
    } else if op == OP_ERROR {
        if n < 4 {
            return Err(DecErr::ShortHeader);
        }
        let z = exec_find_zero(dg, 4);
        proof {
            lemma_find_zero_bounds(dg@, 4);
        }
        if z >= n {
            return Err(DecErr::UnterminatedMessage);
        }
        if z + 1 != n {
            return Err(DecErr::TrailingBytes);
        }
        Ok(Pkt::Error { code: read_be16(dg, 2), msg: Span { start: 4, len: z - 4 } })
    } else if op == OP_OACK {
        if n == 2 {
            return Err(DecErr::EmptyOack);
        }
        match parse_opts(dg, 2, lim.max_options as usize) {
            Ok(opts) => Ok(Pkt::Oack { opts }),
            Err(e) => Err(e),
        }
    } else if lim.pq_enabled && (op == OP_KEMINIT || op == OP_KEMREPLY) {
        if n < 4 {
            return Err(DecErr::ShortHeader);
        }
        if dg[2] != 1 || dg[3] != 1 {
            return Err(DecErr::BadHsVersion);
        }
        if op == OP_KEMINIT {
            if n != KEMINIT_LEN {
                return Err(DecErr::BadLength);
            }
            Ok(Pkt::KemInit { nonce: Span { start: 4, len: 32 }, ct: Span { start: 36, len: 1088 } })
        } else {
            if n != KEMREPLY_LEN {
                return Err(DecErr::BadLength);
            }
            Ok(Pkt::KemReply { sid: Span { start: 4, len: 8 }, confirm: Span { start: 12, len: 32 } })
        }
    } else if lim.pq_enabled && op == OP_ADATA {
        if n < 4 {
            return Err(DecErr::ShortHeader);
        }
        if n < 36 {
            return Err(DecErr::BadLength);
        }
        if n - 36 > lim.max_payload as usize {
            return Err(DecErr::PayloadTooLong);
        }
        Ok(
            Pkt::AData {
                block: read_be16(dg, 2),
                payload: Span { start: 4, len: n - 36 },
                tag: Span { start: n - 32, len: 32 },
            },
        )
    } else if lim.pq_enabled && op == OP_AACK {
        if n < 4 {
            return Err(DecErr::ShortHeader);
        }
        if n != AACK_LEN {
            return Err(DecErr::BadLength);
        }
        Ok(Pkt::AAck { block: read_be16(dg, 2), tag: Span { start: 4, len: 32 } })
    } else {
        Err(DecErr::UnknownOpcode)
    }
}

// ---------------------------------------------------------------------------
// Owned packets, for building and encoding
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Opt {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

impl View for Opt {
    type V = SpecOpt;

    open spec fn view(&self) -> SpecOpt {
        (self.name@, self.value@)
    }
}

pub open spec fn opts_view(v: Seq<Opt>) -> Seq<SpecOpt> {
    v.map_values(|o: Opt| o@)
}

/// A packet that owns its octets (what F1 builds, and what `encode` takes).
#[derive(Clone, Debug)]
pub enum Packet {
    Req { wrq: bool, filename: Vec<u8>, mode: Vec<u8>, options: Vec<Opt> },
    Data { block: u16, payload: Vec<u8> },
    Ack { block: u16 },
    Error { code: u16, msg: Vec<u8> },
    Oack { options: Vec<Opt> },
    KemInit { version: u8, suite: u8, nonce: Vec<u8>, ct: Vec<u8> },
    KemReply { version: u8, suite: u8, sid: Vec<u8>, confirm: Vec<u8> },
    AData { block: u16, payload: Vec<u8>, tag: Vec<u8> },
    AAck { block: u16, tag: Vec<u8> },
}

impl View for Packet {
    type V = SpecPacket;

    open spec fn view(&self) -> SpecPacket {
        match self {
            Packet::Req { wrq, filename, mode, options } => SpecPacket::Req {
                wrq: *wrq,
                filename: filename@,
                mode: mode@,
                options: opts_view(options@),
            },
            Packet::Data { block, payload } => SpecPacket::Data { block: *block, payload: payload@ },
            Packet::Ack { block } => SpecPacket::Ack { block: *block },
            Packet::Error { code, msg } => SpecPacket::Error { code: *code, msg: msg@ },
            Packet::Oack { options } => SpecPacket::Oack { options: opts_view(options@) },
            Packet::KemInit { version, suite, nonce, ct } => SpecPacket::KemInit {
                version: *version,
                suite: *suite,
                nonce: nonce@,
                ct: ct@,
            },
            Packet::KemReply { version, suite, sid, confirm } => SpecPacket::KemReply {
                version: *version,
                suite: *suite,
                sid: sid@,
                confirm: confirm@,
            },
            Packet::AData { block, payload, tag } => SpecPacket::AData {
                block: *block,
                payload: payload@,
                tag: tag@,
            },
            Packet::AAck { block, tag } => SpecPacket::AAck { block: *block, tag: tag@ },
        }
    }
}

pub fn copy_bytes(s: &[u8]) -> (r: Vec<u8>)
    ensures
        r@ == s@,
{
    let mut v: Vec<u8> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len()
        invariant
            0 <= i <= s.len(),
            v@ == s@.subrange(0, i as int),
        decreases s.len() - i,
    {
        v.push(s[i]);
        i += 1;
        assert(v@ =~= s@.subrange(0, i as int));
    }
    assert(s@.subrange(0, s.len() as int) =~= s@);
    v
}

fn own_opts(o: &Opts, dg: &[u8]) -> (r: Vec<Opt>)
    requires
        o.ok(dg@.len()),
    ensures
        opts_view(r@) =~= o.of(dg@),
{
    let mut v: Vec<Opt> = Vec::new();
    let mut i = 0;
    while i < o.count
        invariant
            0 <= i <= o.count,
            o.ok(dg@.len()),
            opts_view(v@) =~= o.of(dg@).take(i as int),
        decreases o.count - i,
    {
        let e = o.arr[i];
        let opt = Opt { name: copy_bytes(e.name.bytes(dg)), value: copy_bytes(e.value.bytes(dg)) };
        let ghost prev = v@;
        v.push(opt);
        assert(v@ =~= prev.push(opt));
        assert(opts_view(v@) =~= opts_view(prev).push(opt@));
        assert(opt@ == o.of(dg@)[i as int]);
        i += 1;
        assert(opts_view(v@) =~= o.of(dg@).take(i as int));
    }
    v
}

/// Copy a decoded packet out of its datagram.
pub fn to_owned(p: &Pkt, dg: &[u8]) -> (r: Packet)
    requires
        p.ok(dg@.len()),
    ensures
        r@ == p.of(dg@),
{
    match p {
        Pkt::Req { wrq, filename, mode, opts } => Packet::Req {
            wrq: *wrq,
            filename: copy_bytes(filename.bytes(dg)),
            mode: copy_bytes(mode.bytes(dg)),
            options: own_opts(opts, dg),
        },
        Pkt::Data { block, payload } => Packet::Data {
            block: *block,
            payload: copy_bytes(payload.bytes(dg)),
        },
        Pkt::Ack { block } => Packet::Ack { block: *block },
        Pkt::Error { code, msg } => Packet::Error { code: *code, msg: copy_bytes(msg.bytes(dg)) },
        Pkt::Oack { opts } => Packet::Oack { options: own_opts(opts, dg) },
        Pkt::KemInit { nonce, ct } => Packet::KemInit {
            version: 1,
            suite: 1,
            nonce: copy_bytes(nonce.bytes(dg)),
            ct: copy_bytes(ct.bytes(dg)),
        },
        Pkt::KemReply { sid, confirm } => Packet::KemReply {
            version: 1,
            suite: 1,
            sid: copy_bytes(sid.bytes(dg)),
            confirm: copy_bytes(confirm.bytes(dg)),
        },
        Pkt::AData { block, payload, tag } => Packet::AData {
            block: *block,
            payload: copy_bytes(payload.bytes(dg)),
            tag: copy_bytes(tag.bytes(dg)),
        },
        Pkt::AAck { block, tag } => Packet::AAck { block: *block, tag: copy_bytes(tag.bytes(dg)) },
    }
}

impl Opt {
    pub fn dup(&self) -> (r: Opt)
        ensures
            r@ == self@,
    {
        Opt { name: copy_bytes(self.name.as_slice()), value: copy_bytes(self.value.as_slice()) }
    }
}

pub fn dup_opts(v: &Vec<Opt>) -> (r: Vec<Opt>)
    ensures
        opts_view(r@) =~= opts_view(v@),
{
    let mut out: Vec<Opt> = Vec::new();
    let mut i = 0;
    while i < v.len()
        invariant
            0 <= i <= v.len(),
            opts_view(out@) =~= opts_view(v@).take(i as int),
        decreases v.len() - i,
    {
        let o = v[i].dup();
        let ghost prev = out@;
        out.push(o);
        assert(out@ =~= prev.push(o));
        assert(opts_view(out@) =~= opts_view(prev).push(o@));
        i += 1;
        assert(opts_view(out@) =~= opts_view(v@).take(i as int));
    }
    out
}

impl Packet {
    /// A copy, equal to the original as the specification sees packets.
    pub fn dup(&self) -> (r: Packet)
        ensures
            r@ == self@,
    {
        match self {
            Packet::Req { wrq, filename, mode, options } => Packet::Req {
                wrq: *wrq,
                filename: copy_bytes(filename.as_slice()),
                mode: copy_bytes(mode.as_slice()),
                options: dup_opts(options),
            },
            Packet::Data { block, payload } => Packet::Data {
                block: *block,
                payload: copy_bytes(payload.as_slice()),
            },
            Packet::Ack { block } => Packet::Ack { block: *block },
            Packet::Error { code, msg } => Packet::Error {
                code: *code,
                msg: copy_bytes(msg.as_slice()),
            },
            Packet::Oack { options } => Packet::Oack { options: dup_opts(options) },
            Packet::KemInit { version, suite, nonce, ct } => Packet::KemInit {
                version: *version,
                suite: *suite,
                nonce: copy_bytes(nonce.as_slice()),
                ct: copy_bytes(ct.as_slice()),
            },
            Packet::KemReply { version, suite, sid, confirm } => Packet::KemReply {
                version: *version,
                suite: *suite,
                sid: copy_bytes(sid.as_slice()),
                confirm: copy_bytes(confirm.as_slice()),
            },
            Packet::AData { block, payload, tag } => Packet::AData {
                block: *block,
                payload: copy_bytes(payload.as_slice()),
                tag: copy_bytes(tag.as_slice()),
            },
            Packet::AAck { block, tag } => Packet::AAck {
                block: *block,
                tag: copy_bytes(tag.as_slice()),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Executable encoding
// ---------------------------------------------------------------------------

pub fn push_all(out: &mut Vec<u8>, s: &[u8])
    ensures
        final(out)@ == old(out)@ + s@,
{
    let ghost start = out@;
    let mut i = 0;
    while i < s.len()
        invariant
            0 <= i <= s.len(),
            out@ == start + s@.subrange(0, i as int),
        decreases s.len() - i,
    {
        out.push(s[i]);
        i += 1;
        assert(out@ =~= start + s@.subrange(0, i as int));
    }
    assert(s@.subrange(0, s.len() as int) =~= s@);
}

pub fn push_be16(out: &mut Vec<u8>, x: u16)
    ensures
        final(out)@ == old(out)@ + be16_seq(x),
{
    out.push((x / 256) as u8);
    out.push((x % 256) as u8);
    assert(final(out)@ =~= old(out)@ + be16_seq(x));
}

pub fn has_no_zero(s: &[u8]) -> (r: bool)
    ensures
        r == no_zero(s@),
{
    let mut i = 0;
    while i < s.len()
        invariant
            0 <= i <= s.len(),
            forall|k: int| 0 <= k < i ==> s@[k] != 0,
        decreases s.len() - i,
    {
        if s[i] == 0 {
            return false;
        }
        i += 1;
    }
    true
}

fn check_opts(v: &Vec<Opt>) -> (r: bool)
    ensures
        r == opts_ok(opts_view(v@)),
{
    let ghost o = opts_view(v@);
    if v.len() > OPTIONS_CAP {
        return false;
    }
    let mut i = 0;
    while i < v.len()
        invariant
            0 <= i <= v.len(),
            o == opts_view(v@),
            forall|k: int|
                0 <= k < i ==> (#[trigger] o[k]).0.len() > 0 && no_zero(o[k].0) && no_zero(o[k].1),
            forall|a: int, b: int| 0 <= a < b < i ==> !lower_eq(#[trigger] o[a].0, #[trigger] o[b].0),
        decreases v.len() - i,
    {
        let name = v[i].name.as_slice();
        let value = v[i].value.as_slice();
        assert(o[i as int] == v@[i as int]@);
        if name.len() == 0 || !has_no_zero(name) || !has_no_zero(value) {
            return false;
        }
        let mut j = 0;
        while j < i
            invariant
                0 <= j <= i < v.len(),
                o == opts_view(v@),
                name@ == o[i as int].0,
                forall|a: int| 0 <= a < j ==> !lower_eq(#[trigger] o[a].0, o[i as int].0),
            decreases i - j,
        {
            assert(o[j as int] == v@[j as int]@);
            if lower_eq_slices(v[j].name.as_slice(), name) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

fn push_opts(out: &mut Vec<u8>, v: &Vec<Opt>)
    ensures
        final(out)@ == old(out)@ + enc_opts(opts_view(v@)),
{
    let ghost start = out@;
    let ghost o = opts_view(v@);
    let mut i = 0;
    assert(o.take(0) =~= Seq::<SpecOpt>::empty());
    assert(start =~= start + enc_opts(o.take(0)));
    while i < v.len()
        invariant
            0 <= i <= v.len(),
            o == opts_view(v@),
            out@ == start + enc_opts(o.take(i as int)),
        decreases v.len() - i,
    {
        assert(o[i as int] == v@[i as int]@);
        proof {
            lemma_enc_opts_take(o, i as int);
        }
        push_all(out, v[i].name.as_slice());
        out.push(0);
        push_all(out, v[i].value.as_slice());
        out.push(0);
        i += 1;
        assert(out@ =~= start + enc_opts(o.take(i as int)));
    }
    assert(o.take(v.len() as int) =~= o);
}

/// pqt_encode: `Some` exactly for the packets D-F2-4 accepts, and then the
/// octets `spec_encode` gives.
pub fn encode(p: &Packet) -> (r: Option<Vec<u8>>)
    ensures
        r is Some <==> encodable(p@),
        r is Some ==> r->Some_0@ == spec_encode(p@),
{
    let mut out: Vec<u8> = Vec::new();
    match p {
        Packet::Req { wrq, filename, mode, options } => {
            if filename.len() == 0 || !has_no_zero(filename.as_slice()) || !has_no_zero(
                mode.as_slice(),
            ) || !check_opts(options) {
                return None;
            }
            push_be16(
                &mut out,
                if *wrq {
                    OP_WRQ
                } else {
                    OP_RRQ
                },
            );
            push_all(&mut out, filename.as_slice());
            out.push(0);
            push_all(&mut out, mode.as_slice());
            out.push(0);
            push_opts(&mut out, options);
            assert(out@ =~= spec_encode(p@));
            if out.len() > REQUEST_MAX_LEN {
                return None;
            }
        },
        Packet::Data { block, payload } => {
            if payload.len() > BLKSIZE_RFC_MAX as usize {
                return None;
            }
            push_be16(&mut out, OP_DATA);
            push_be16(&mut out, *block);
            push_all(&mut out, payload.as_slice());
        },
        Packet::Ack { block } => {
            push_be16(&mut out, OP_ACK);
            push_be16(&mut out, *block);
        },
        Packet::Error { code, msg } => {
            if *code > 8 || !has_no_zero(msg.as_slice()) {
                return None;
            }
            push_be16(&mut out, OP_ERROR);
            push_be16(&mut out, *code);
            push_all(&mut out, msg.as_slice());
            out.push(0);
        },
        Packet::Oack { options } => {
            if options.len() == 0 || !check_opts(options) {
                return None;
            }
            push_be16(&mut out, OP_OACK);
            push_opts(&mut out, options);
        },
        Packet::KemInit { version, suite, nonce, ct } => {
            if *version != 1 || *suite != 1 || nonce.len() != HS_NONCE_LEN || ct.len()
                != KEM_CT_LEN {
                return None;
            }
            push_be16(&mut out, OP_KEMINIT);
            out.push(*version);
            out.push(*suite);
            push_all(&mut out, nonce.as_slice());
            push_all(&mut out, ct.as_slice());
        },
        Packet::KemReply { version, suite, sid, confirm } => {
            if *version != 1 || *suite != 1 || sid.len() != SID_LEN || confirm.len() != TAG_LEN {
                return None;
            }
            push_be16(&mut out, OP_KEMREPLY);
            out.push(*version);
            out.push(*suite);
            push_all(&mut out, sid.as_slice());
            push_all(&mut out, confirm.as_slice());
        },
        Packet::AData { block, payload, tag } => {
            if payload.len() > BLKSIZE_RFC_MAX as usize || tag.len() != TAG_LEN {
                return None;
            }
            push_be16(&mut out, OP_ADATA);
            push_be16(&mut out, *block);
            push_all(&mut out, payload.as_slice());
            push_all(&mut out, tag.as_slice());
        },
        Packet::AAck { block, tag } => {
            if tag.len() != TAG_LEN {
                return None;
            }
            push_be16(&mut out, OP_AACK);
            push_be16(&mut out, *block);
            push_all(&mut out, tag.as_slice());
        },
    }
    assert(out@ =~= spec_encode(p@));
    Some(out)
}

/// pqt_option_find: the index of the option named `name`, ignoring case,
/// or `opts.len()` when there is none.
pub fn option_find(opts: &Vec<Opt>, name: &[u8]) -> (r: usize)
    ensures
        r <= opts@.len(),
        r < opts@.len() ==> lower_eq(opts@[r as int].name@, name@),
        forall|k: int| 0 <= k < r ==> !lower_eq(#[trigger] opts@[k].name@, name@),
{
    let mut i = 0;
    while i < opts.len()
        invariant
            0 <= i <= opts.len(),
            forall|k: int| 0 <= k < i ==> !lower_eq(#[trigger] opts@[k].name@, name@),
        decreases opts.len() - i,
    {
        if lower_eq_slices(opts[i].name.as_slice(), name) {
            return i;
        }
        i += 1;
    }
    i
}

} // verus!
