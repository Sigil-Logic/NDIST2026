// Verus example: the ACK packet of the pq-tftp codec (F2), proved total,
// panic-free, and round-tripping.  Checked with:
//     ./check.sh            (verus --no-cheating --rlimit 30 ack_codec.rs)
// Ported by hand from work/sys/jakebeal-rust/src/codec.rs; only the ACK
// path, so it says nothing about the other opcodes.
use vstd::prelude::*;

verus! {

pub const ACK: u16 = 4;

/// The wire value of two big-endian octets (D-F2-1: "Integers are big-endian").
pub open spec fn be16_spec(hi: u8, lo: u8) -> int {
    (hi as int) * 256 + (lo as int)
}

#[derive(PartialEq, Eq)]
pub enum DecodeError { Empty, ShortHeader, UnknownOpcode, BadLength }

fn be16(d: &[u8], at: usize) -> (r: u16)
    requires at + 1 < d.len(),
    ensures r == be16_spec(d[at as int], d[at + 1]),
{
    let hi = d[at];
    let lo = d[at + 1];
    // Shifts and masks are invisible to ordinary arithmetic reasoning;
    // bit_vector proves the identity in isolation, with no context.
    assert(((hi as u16) << 8u16) | (lo as u16) == (hi as u16) * 256 + (lo as u16)) by (bit_vector);
    ((hi as u16) << 8) | (lo as u16)
}

fn push_be16(out: &mut Vec<u8>, x: u16)
    ensures
        final(out)@.len() == old(out)@.len() + 2,
        final(out)@.subrange(0, old(out)@.len() as int) == old(out)@,
        be16_spec(final(out)@[old(out)@.len() as int], final(out)@[old(out)@.len() as int + 1]) == x,
{
    let hi = (x >> 8) as u8;
    let lo = (x & 0xff) as u8;
    assert((((x >> 8u16) as u8) as u16) * 256 + (((x & 0xffu16) as u8) as u16) == x) by (bit_vector);
    out.push(hi);
    out.push(lo);
}

/// Equal wire values mean equal octets, so be16 loses nothing.
proof fn lemma_be16_injective(a: u8, b: u8, c: u8, e: u8)
    requires be16_spec(a, b) == be16_spec(c, e),
    ensures a == c && b == e,
{
}

// SL-VER-P001 satisfies PQT-REQ-107 (encoding half), D-F2-1.
// D-F2-1: "ACK | be16(4) ‖ be16(block)"
pub fn encode_ack(block: u16) -> (out: Vec<u8>)
    ensures
        out@.len() == 4,
        be16_spec(out@[0], out@[1]) == ACK,
        be16_spec(out@[2], out@[3]) == block,
{
    let mut out: Vec<u8> = Vec::new();
    push_be16(&mut out, ACK);
    push_be16(&mut out, block);
    out
}

// SL-VER-P002 satisfies PQT-REQ-106 (total, reads nothing outside the
// datagram: every index is proved in bounds) and D-F2-3, ACK row:
// "length < 4: SHORT_HEADER; length > 4: BAD_LENGTH".
// Only the ACK opcode is accepted here; every other opcode is UnknownOpcode,
// which is this example's simplification, not the codec's behavior.
pub fn decode_ack(d: &[u8]) -> (r: Result<u16, DecodeError>)
    ensures
        d.len() == 0 ==> r == Err::<u16, DecodeError>(DecodeError::Empty),
        d.len() == 1 ==> r == Err::<u16, DecodeError>(DecodeError::ShortHeader),
        d.len() >= 2 && be16_spec(d[0], d[1]) != ACK ==> r == Err::<u16, DecodeError>(DecodeError::UnknownOpcode),
        d.len() >= 2 && be16_spec(d[0], d[1]) == ACK && d.len() < 4 ==> r == Err::<u16, DecodeError>(DecodeError::ShortHeader),
        d.len() >= 2 && be16_spec(d[0], d[1]) == ACK && d.len() > 4 ==> r == Err::<u16, DecodeError>(DecodeError::BadLength),
        r is Ok <==> (d.len() == 4 && be16_spec(d[0], d[1]) == ACK),
        r is Ok ==> be16_spec(d[2], d[3]) == r->Ok_0,
{
    let n = d.len();
    if n == 0 { return Err(DecodeError::Empty); }
    if n == 1 { return Err(DecodeError::ShortHeader); }
    if be16(d, 0) != ACK { return Err(DecodeError::UnknownOpcode); }
    if n < 4 { return Err(DecodeError::ShortHeader); }
    if n > 4 { return Err(DecodeError::BadLength); }
    Ok(be16(d, 2))
}

// SL-VER-P003 satisfies PQT-REQ-107: "Decoding the encoding of a
// well-formed packet shall yield the same packet."
fn round_trip_encode_decode(block: u16) {
    let e = encode_ack(block);
    let r = decode_ack(e.as_slice());
    assert(r == Ok::<u16, DecodeError>(block));
}

// SL-VER-P004 satisfies PQT-REQ-107: "Encoding the decoding of a datagram
// that decodes shall yield the same datagram."
fn round_trip_decode_encode(d: &[u8])
    requires d.len() == 4 && be16_spec(d[0], d[1]) == ACK,
{
    let r = decode_ack(d);
    let b = match r { Ok(b) => b, Err(_) => { assert(false); return; } };
    let e = encode_ack(b);
    proof { lemma_be16_injective(d[0], d[1], e@[0], e@[1]); lemma_be16_injective(d[2], d[3], e@[2], e@[3]); }
    assert(e@ =~= d@);
}

// SL-VER-R001: witness that SL-VER-P004's precondition is satisfiable, so
// P004 is not vacuous.  Delete the precondition's witness and P004 proves
// nothing.
fn witness_p004() {
    let d: [u8; 4] = [0, 4, 0x12, 0x34];
    round_trip_decode_encode(&d);
}

// SL-VER-R002: witness that decode_ack can return Ok at all.
fn witness_ok() {
    let d: [u8; 4] = [0, 4, 0, 1];
    let r = decode_ack(&d);
    assert(r == Ok::<u16, DecodeError>(1u16));
}

fn main() {}

} // verus!
