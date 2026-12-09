# F1, F2 and F4 in Verus: a verified TFTP core, with a client and a server

**Status**: Draft for review
**Date**: 2026-12-08
**Parts**: F1 (transfer state machine, negotiation, TID check), F2 (codec), and F4 (per-block integrity, and its composition with F1)
**Tool**: Verus 0.2026.12.06.d8ac11a (Rust 1.100.1, Z3 bundled)
**Source**: [`pq-tftp/icd/`](../../../pq-tftp/icd/) layers 3, 6 and 7, and RFC 1350, 1123, 2347, 2348 and 2349; for F4, the Tamarin model in [`work/f3/neemask-tamarin/`](../../f3/neemask-tamarin/)

---

A Rust implementation of TFTP's codec and transfer machine, written in Verus and proved against specifications transcribed from the Digital ICD, with an unverified UDP driver that makes it a working client and server.

| Crate | What it is | Verified |
|---|---|---|
| [`core/`](core/) | F2's codec (`codec.rs`), F1's negotiation (`negotiate.rs`), F1's transfer machine and TID check (`machine.rs`), F4's integrity layer (`integrity.rs`), and F1 composed with F4 (`pq.rs`).  Pure: no clock, no socket, no file | yes: 236 obligations, 0 errors |
| [`udp/`](udp/) | The driver loop of 07-c-api.md §8, the `pqtftp` client and `pqtftpd` server, the HMAC-SHA-256 provider (`crypto.rs`), and the trace-corpus runner | no |

## Running it

```bash
# verify (Verus on PATH; see "Installing Verus" below)
cargo verus verify -p pqtftp-core      # verification results:: 236 verified, 0 errors

# test: the F1/F2 trace corpus, and client against server over loopback UDP
cargo test -p pqtftp-udp               # 111 traces (F1, F2, F4), 0 failed; 5 loopback tests

# use
cargo build --release
target/release/pqtftpd -p 6969 -w /srv/tftp            # serve; -w accepts writes
target/release/pqtftp -b 1428 -s get localhost:6969 fw.bin
target/release/pqtftp put localhost:6969 image.bin
```

A plain `cargo build` compiles the same source: Verus's specifications and proofs are erased.

## What is proved

Every function in `core/` is verified, so none of it can panic, overflow, divide by zero, or index out of bounds, and every loop and recursion terminates.  Beyond that:

| Criterion | What Verus proves | Where |
|---|---|---|
| PQT-REQ-101, 102, 104 to 106, 109, 110; D-F2-3 | `decode` equals `spec_decode`, a clause-by-clause transcription of D-F2-3's decode order, for every datagram and every limit: the same packet, or the same first failure | `codec::decode` |
| PQT-SC-106.1 | decoding is total: `decode` has no precondition on the datagram and returns for every input | `codec::decode` |
| PQT-SC-106.2 | every span of a decoded packet lies inside the datagram, and decoding allocates nothing | `Pkt::ok`, `codec::decode` |
| PQT-REQ-107, first half | for every packet D-F2-4 accepts, decoding its encoding under the most permissive limits yields it, field for field | `lemma_encode_decode` |
| PQT-REQ-107, second half | for every datagram that decodes under any limits, encoding the result gives back exactly that datagram | `lemma_decode_encode` |
| D-F2-4 | `encode` returns octets exactly for the packets D-F2-4 accepts, and then exactly `spec_encode`'s | `codec::encode` |
| D-F1-7 | every decimal the responder writes into an OACK parses back to its value and has no leading zero | `lemma_fmt_decimal`, `fmt_decimal` |
| PQT-REQ-309 | an OACK accepted under `pq_required` agrees on PQ; an accepted OACK's blksize is at least 8 | `negotiate::oack_check` |
| PQT-SC-212.1; D-F1-1 | across a machine's life, DONE is emitted in exactly one step, as that step's last action, right after CANCEL_TIMER; afterwards every call returns `E_STATE` | `post_core`, `Machine::step` |
| D-F1-2 | a refused event changes nothing; at most 6 actions per step (PQT_XFER_ACTIONS_MAX) | `post_core` |
| PQT-SC-206.1 | at a sender, an ACK for any block but the outstanding one produces no action and no change of state, timer included | `Machine::step` |
| PQT-SC-207.1 | at a receiver, a duplicate of the last DATA elicits exactly the previous ACK, with the expected block and the timer unchanged | `Machine::step` |
| PQT-SC-204.1 | an ERROR from the peer ends the transfer with no SEND: aborted, or completed while dallying | `Machine::step` |
| PQT-SC-212.2, 208.2 | DONE(abandoned) occurs only on a TIMER event | `Machine::step` |
| PQT-SC-208.1 | a timeout never shortens the retransmission timeout; it stays within `[rto_min, rto_max]` | `Machine::step`, `inv` |
| PQT-SC-104.4 | no DELIVER of block 0 | `act_ok` |
| PQT-SC-211.1 | block numbers never wrap.  The machine counts blocks in `u16`, and Verus forbids overflow, so `n + 1` had to be proved in range: the invariant that a sender which may need block n + 1 has `n < 65535` follows from D-F1-8's block ceiling | `inv`, `Machine::on_data_ready`, `Machine::receive` |
| PQT-SC-202.1 | the TID check's reply to a foreign datagram is ERROR 5 addressed to that datagram's own source, and the check cannot modify the machine (`&self`) | `Machine::tid_check` |
| PQT-SC-104.1 | every block number is 16 bits, in the specification as in the code | the types |
| PQT-REQ-401, 402 | F4's wrap turns DATA into ADATA tagged `spec_mac(Kdata, be16(block) ‖ payload)` and ACK into AACK tagged `spec_mac(Kack, be16(block))`, and lets no plain DATA or ACK out | `Integ::wrap` |
| PQT-REQ-403 | what F4 passes to F1 as DATA (ACK) arrived as ADATA (AACK) carrying exactly that tag under exactly that key; a wrong tag, the other key's tag, or a plain DATA or ACK never passes | `Integ::unwrap` |
| PQT-REQ-309 | a plain DATA or ACK in an authenticated transfer never passes | `Integ::unwrap` |
| PQT-REQ-404 | every failure counts one; ABORT is exactly the failure that reaches `auth_failure_max`; afterwards every call is refused | `Integ::unwrap`, `note_malformed` |
| PQT-REQ-406 | tags are compared by a loop that examines every octet and accumulates differences with OR, with no branch on their contents, proved equal to equality.  That this takes constant time is a property of the compiled code, which no Verus proof states | `integrity::ct_eq` |
| PQT-REQ-311 | F4's keys are overwritten with zeros at the transfer's DONE, whatever the outcome, and the layer then refuses every call; DONE being the last action (proved for F1) means nothing is sent unwrapped after it | `Integ::wipe`, `PqEndpoint::finish` |
| PQT-SC-403.1 | in the composition, a packet F4 fails, short of the limit, produces no action and leaves F1's state, timer included, exactly as it was | `PqEndpoint::step` |
| PQT-REQ-401, 402 (composed) | once F4 is keyed, no plain DATA or ACK leaves the composition, short of an ABORT, whose ERROR 2 goes out unwrapped as D-F4-3 says | `PqEndpoint::step` |

The trusted base is Verus, Z3, Rust's compiler, and vstd's specifications of `Vec` and slices, and, for F4, one stated assumption: that an implementation of the `MacProvider` trait computes `spec_mac`, the uninterpreted ideal MAC of ASSUMPTIONS.md A-01.  `udp/src/crypto.rs` implements it with HMAC-SHA-256 from RustCrypto.  Nothing else is assumed about the MAC, and the proofs hold for any function in its place.  The source contains no `assume`, `admit`, `external_body`, `external`, or `unsafe`:

```bash
grep -rnE 'assume\(|admit\(|external_body|verifier::external\b|unsafe' --include='*.rs' core/ udp/
```

The one attribute, `#[verifier::loop_isolation(false)]` on `codec::parse_opts`, changes how loop context reaches the solver, and trusts nothing.

## What is not proved

So that nobody reads more into "verified" than is there:

- **The machine is not proved equal to D-F1-1's tables.**  The codec has a full functional specification.  The machine has the properties in the table above, which are the requirements the corpus's reject traces are about, but no `spec_step` it refines.  Its exact action lists, the RTO estimator's values, and the OACK check's individual rejections are tested by the corpus, not proved.
- **`request_decide`, `in_domain`, `build_conditions`, and most of `oack_check` are verified only for safety** (no panic or overflow) and for the few postconditions they state.  Their order of checks, D-F1-4, is tested by the `request_decide` traces.
- **F4's security is not proved here, only its conformance.**  Verus proves that F4 does what D-F4-1 and D-F4-2 say, over an ideal MAC.  That doing so makes the protocol secure is the Tamarin model's claim ([`work/f3/neemask-tamarin/`](../../f3/neemask-tamarin/)), and the two are linked by reading, not by a proof: `spec_mac`, `data_msg`, and `ack_msg` here are the model's `mac(Kdata, <n, p>)` and `mac(Kack, n)`.
- **No F3 yet.**  The composition takes its transfer keys from a `KeySource`; the traces supply them from their setup, and F3's handshake and D-F3-3's key derivation are still to come.
- **The driver (`udp/`) is not verified.**  It is ordinary Rust: sockets, the clock, the timer, files, the served root.
- **No liveness.**  Nothing proves that a transfer finishes; RFC 1350 §6 says it cannot be, and PQT-SC-212.3 forbids claiming it.

## What is tested

- **The trace corpus**: all 111 F1, F2 and F4 traces (78 F1, 13 F2, 20 F4) pass: every `accept` trace step for step, and every `reject` trace at the step its mistake shows, for the right reason.  A mutated RTO estimator fails F1-016, F1-032, and F1-033, and a receiver that re-acknowledges DATA 0 fails F1-006, so the runner is not vacuous.  For F4, ACKs tagged under the data key fail F4-001 to 003 and F4-101, and a composition that hands F1 the wrapped packet stalls F4-101 to 103 and F4-106, as reject trace F4-105 predicts.  The F4 traces write keys and tags as symbols; the runner instantiates each fresh symbol as deterministic pseudo-random octets and evaluates each term with the real provider (MAC as HMAC-SHA-256, H as SHA-256), so two terms have equal octets exactly when they are equal terms, short of a hash collision.
- **Loopback** (`udp/tests/loopback.rs`): reads of empty, short, block-multiple, and 300 kB files at blksize 8, 512, and 1428; writes; ERROR 1, 2, 4, and 6 refusals; netascii and mail refused; malformed requests; ERROR 5 to a foreign TID with the transfer continuing; a duplicate ACK left unanswered.
- **Interoperation**: `pqtftpd` serves curl 8.7.1 (with `--tftp-blksize`, and tsize) and macOS's BSD `tftp`, reading and writing.

## Decisions this implementation makes

The ICD's, recorded in its profiles; this implementation follows them:

- **octet mode only.**  netascii and mail are refused with ERROR 4 (PQT-REQ-103).  RFC 1123 §4.2.4 makes netascii a MUST, so this is a deliberate restriction, not RFC compliance.
- **Build constants** (PQT-REQ-235): blksize ceiling 1428 (PQT-PAR-01), timeout 1 to 60 s, transfer ceiling 64 MiB (PQT-PAR-03), 16 options, 5 retransmissions per packet; RTO 1 s initially, 200 ms to 60 s, and a 3 s dally.  They are in `udp/src/lib.rs`, not configuration.
- **Block numbers do not wrap** (PQT-REQ-211): the largest file is 65535 × blksize − 1 octets.
- **No handshake yet.**  The codec handles the PQ packets (F2's half of PQT-REQ-110) and F4 is done and composed with F1, but without F3 there are no transfer keys, so the client and server still run with the PQ feature off.

The driver's:

- A **WRQ's file appears only when its transfer completes**, which for the receiving server is when its dally ends (PQT-REQ-209), up to 3 s after the client has finished.  A name being written counts as existing to a second WRQ, which gets ERROR 6.
- **Names resolve inside the root by their text alone**: an absolute name, any `..` component, or a backslash is outside it (ERROR 2), whatever exists there (PQT-REQ-214).

## Findings

- **PQT-REQ-213 (broadcast requests) is not met by this server.**  Rust's `std::net::UdpSocket` does not report a datagram's destination address, so the driver cannot tell a broadcast request from a unicast one.  Meeting it needs `IP_PKTINFO`/`IP_RECVDSTADDR`, or binding to a unicast address only (`-l`).
- **D-F1-1 does not say what a receiver does with a DATA longer than the agreed blksize** that reaches it as a PACKET.  Through F2 it cannot: the codec refuses it as `PAYLOAD_TOO_LONG`, and it arrives as MALFORMED.  The machine treats it as malformed (ERROR 4, aborted), which keeps `DELIVER` within the agreed blksize as an invariant rather than an assumption about the driver.
- **Writing the specification found a gap in my own postcondition, not in the ICD**: "an ERROR from the peer" means, in REQ, "from the server's address", because no peer is bound yet.  The first statement, using the placeholder peer, was unprovable, as it should have been.

## Installing Verus

Prebuilt releases: https://github.com/verus-lang/verus/releases.  For macOS on Apple silicon:

```bash
curl -LO https://github.com/verus-lang/verus/releases/download/release/0.2026.12.06.d8ac11a/verus-0.2026.12.06.d8ac11a-arm64-macos.zip
unzip verus-*.zip && mv verus-arm64-macos ~/.local/verus
bash ~/.local/verus/macos_allow_gatekeeper.sh
export PATH=$HOME/.local/verus:$PATH
verus --version        # names the Rust toolchain it needs: 1.100.1
```

## License

This work is derived from the PQ-TFTP Digital ICD and so is offered under the same license, [CC BY-NC-SA 4.0](../../../pq-tftp/LICENSE).

<!--
Local Variables:
auto-fill-function: nil
End:
-->
